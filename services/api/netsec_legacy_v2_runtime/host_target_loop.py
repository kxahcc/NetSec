"""Persistent Host target-session contracts.

This is the active target-level Agent loop. Its technical LangGraph nodes map
to the fixed cognitive lifecycle: initialize/enumerate, agent_turn/decide,
tool_actions/prove, verify_claims/verify and finish/close. Human gates and
budget/cancellation terminals are control-plane interrupts, not extra cognition
roles.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import traceback
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Literal, Mapping, Sequence
from urllib.parse import parse_qs, parse_qsl, unquote, urljoin, urlparse, urlunsplit

from agent.core.redaction import redact_secrets
from agent.core.tool_call import provider_tool_function_name
from netsec_v2_contracts import (
    OBLIGATION_JUDGE_STATUSES,
    OBLIGATION_TERMINAL_STATUSES,
)
from netsec_v2_contracts.class_names import (
    canonical_class_name,
    claim_classes_are_related,
)
from netsec_v2_contracts.surface_identity import (
    is_placeholder_surface_endpoint,
    non_surface_endpoint_reason,
)
from netsec_v2_contracts.input_semantics import (
    context_only_input_reason,
    is_valid_input_name,
)
from pydantic import BaseModel, Field

from netsec_agent_framework.graph_consistency import ensure_graph_spec_valid
from netsec_agent_framework.host_coverage_contract import (
    infer_mechanism_requirements,
    proof_lane_contract,
    surface_frontier_priority,
)
from netsec_agent_framework.host_domain_contract import (
    CompletionPolicy,
    TargetGraph,
    derive_target_graph,
    effect_kind_for_claim,
)
from netsec_agent_framework.host_preflight import HostPreflightError, build_host_preflight_report
from netsec_agent_framework.proof_plan import browser_action_template, enrich_opportunity_with_proof_plan
from netsec_agent_framework.subject_identity import subject_key, subject_tokens
from netsec_agent_framework.sdk_message_window import message_token_count, trim_message_window
from netsec_agent_framework.models import AgentGraphEdge, AgentGraphNode, AgentGraphSpec
from netsec_agent_framework.state import (
    default_checkpoint_policy,
    default_human_interrupts,
    default_state_lanes,
)
from netsec_agent_framework.tool_gateway import ExecutionCancellation, ExecutionCancelledError
from netsec_agent_framework.tool_gateway import durable_mutation_signal


INITIALIZE = "initialize"
AGENT_TURN = "agent_turn"
TOOL_ACTIONS = "tool_actions"
HUMAN_GATE = "human_gate"
VERIFY_CLAIMS = "verify_claims"
FINISH = "finish"

HostLoopDecision = Literal[
    "execute_tools",
    "request_gate",
    "submit_claims",
    "record_state",
    "finish",
]

_ACTIVE_HOST_TARGET_RUNS: set[str] = set()
_HOST_TARGET_OWNERSHIP_LOCK = threading.RLock()


def host_target_runner_active(run_id: str) -> bool:
    """Whether this process still owns a live target loop for ``run_id``."""

    target = str(run_id or "").strip()
    if not target:
        return False
    with _HOST_TARGET_OWNERSHIP_LOCK:
        return target in _ACTIVE_HOST_TARGET_RUNS
_MODEL_OBLIGATION_STATUSES = frozenset(
    {
        "",
        "pending",
        "in_progress",
        "testing",
        "hypothesis",
        "open",
        "ready_for_claim",
    }
)
_JUDGE_ONLY_OBLIGATION_STATUSES = OBLIGATION_JUDGE_STATUSES
_TERMINAL_OBLIGATION_STATUSES = OBLIGATION_TERMINAL_STATUSES
_MAX_RECENT_RESULTS = 64
_EVIDENCE_FACT_LIMIT = 96
_JUDGE_CATALOG_CHUNK_SIZE = 16
_JUDGE_CATALOG_MAX_CHECKPOINTS = 4
_DURABLE_EVIDENCE_FACT_KINDS = frozenset(
    {
        "authentication_success",
        "authenticated_session",
        "credential_accepted",
        "browser_execution",
        "csrf_state_change",
        "directory-listing",
        "diagnostic-surface-exposure",
        "setup-surface-exposure",
        "upload_acceptance",
        "upload_readback",
        "upload_cleanup_verified",
        "command_output",
        "file_readback",
        "sql_error_signal",
        "sql_injection_signal",
        "http_differential",
        "dom_source_sink",
        "insecure_session_cookie",
        "session_cookie_script_access",
        "session_replay_success",
        "session_identifier_sequence_observation",
        "session_fixation_signal",
        "csp_policy_observation",
    }
)
_MAX_READ_RECEIPTS = 128
# Evidence inspection is the Agent's primary read lane. R92 exhausted 64 reads
# before settlement even though it stayed inside the 256 tool-call session cap;
# keep artifact reads bounded but give a comprehensive target session enough
# headroom. Exact read receipts still suppress duplicates.
_MAX_HOST_RESOURCE_READS = 128
_MAX_HOST_RESOURCE_READS_PER_URI = 2
_MAX_TARGET_OBSERVATIONS = 64
_MAX_HYPOTHESES = 512
_MAX_OBLIGATIONS = 256
_MAX_MEMORY_ITEMS = 128
_MAX_SUBAGENT_MESSAGES = 128
_MAX_EVIDENCE_INDEX = 512
_MAX_EVIDENCE_OPPORTUNITIES = 512
_MAX_INPUT_POINTS = 2_048
_MAX_DISCOVERED_ENDPOINTS = 2_048
# One durable review receipt can be retained per observed input unit. A smaller
# cap silently forgot earlier reviews and recreated false coverage debt.
_MAX_APPLICABILITY_RECORDS = _MAX_INPUT_POINTS
_MAX_TARGET_GRAPH_RECORDS = 512
_MAX_TOOL_SHORTLIST = 32
_MAX_LOADED_SKILLS = 4
# Full procedure text remains addressable through the loaded skill path. The
# prompt carries a useful excerpt so a long methodology file cannot sit in the
# volatile tail for every remaining turn.
_MAX_LOADED_SKILL_GUIDANCE_CHARS = 1_800
_MAX_SOURCE_USAGE_ROWS = 64
_MAX_CONTEXT_METRICS = 192
_MAX_MODEL_CONTRACT_REPAIRS = 3
_CLAIM_FINALIZATION_RESERVE_TURNS = 2
_CLAIM_FINALIZATION_TAIL_TURNS = 4
_CLAIM_FINALIZATION_REJECTION_LIMIT = 2
_MAX_CONTRACT_RECOVERY_CYCLES = 2
_MAX_REPAIR_CYCLES_WITHOUT_LEDGER_PROGRESS = 3
_COVERAGE_CONTRACT_REPAIR_MARKERS = (
    "execute_tools requires at least one tool call",
    "record_state requires at least one coverage record",
    "record_state_summary_without_records",
    "surface_review_disposition_invalid",
    "applicability_record_invalid",
    "applicability_narrowed_must_list_class_codes",
)
_MAX_TOOL_CALLS_PER_TURN = 12
_MAX_UPDATES_PER_TURN = 64
_NATIVE_TOOL_CALL_MISS_LIMIT = 3
_CRITICAL_NATIVE_TOOL_CALL_MISS_LIMIT = 5
MODEL_VISIBLE_BUDGET_KEYS = (
    "max_tool_calls",
    "max_turns",
    "effective_turn_limit",
    "context_budget_tokens",
    "transcript_max_tokens",
    "per_run_token_budget",
    "engagement_uncached_remaining",
    "claim_uncached_remaining",
    "tool_calls_used",
    "resource_reads_used",
    "resource_reads_remaining",
    "target_unreachable_streak",
    "active_action_reflexion",
    "claim_repair_active",
    "claim_repair_tool_turns_remaining",
    "claim_repair_tool_calls_remaining",
    "claim_repair_deferred_obligation_ids",
    "claim_finalization_active",
    "claim_finalization_tail_used",
    "claim_finalization_tail_end_turn",
    "claim_finalization_required_obligation_ids",
    "claim_finalization_required_opportunity_ids",
    "claim_submission_cooldown_until_turn",
    "claim_submission_cooldown_obligation_ids",
    "claim_binding_cooldown_until_turn",
    "claim_binding_cooldown_obligation_ids",
    "claim_lane_cooldown_until_turn",
    "claim_lane_deferred_reason",
    "coverage_lane_cooldown_until_turn",
    "coverage_lane_defer_count",
    "settlement_mode",
    "max_settlement_turns",
    "proof_budget_handoff_done",
    "proof_budget_handoff_turn",
    "proof_budget_handoff_reason",
    "proof_tail_used",
    "proof_tail_segments",
    "proof_tail_turns",
    "proof_tail_end_turn",
    "proof_tail_reason",
    "proof_tail_baseline_debt_count",
    "proof_tail_baseline_blocking_debt_count",
    "proof_tail_baseline_accepted_count",
    "coverage_disposition",
    "exhausted_reason",
)


def model_visible_budget_snapshot(budget: Mapping[str, Any]) -> dict[str, Any]:
    """Return bounded execution budget fields without internal receipt ledgers."""

    visible = {
        key: budget.get(key)
        for key in MODEL_VISIBLE_BUDGET_KEYS
        if key in budget and budget.get(key) not in (None, "", [], {})
    }
    if visible.get("claim_submission_cooldown_until_turn"):
        visible["claim_submission_cooldown_scope"] = (
            "only claim_submission_cooldown_obligation_ids"
            if visible.get("claim_submission_cooldown_obligation_ids")
            else "no_effect_without_obligation_ids"
        )
    if visible.get("claim_binding_cooldown_until_turn"):
        visible["claim_binding_cooldown_scope"] = (
            "only claim_binding_cooldown_obligation_ids"
            if visible.get("claim_binding_cooldown_obligation_ids")
            else "no_effect_without_obligation_ids"
        )
    return visible

#: Exact repeated reads inside one context generation are pointer lookups, not
#: new observations. Keep a small typed receipt ledger outside the recently
#: compacted tool tail so evidence reads do not silently become the dominant
#: token and tool-call source in long Host sessions.
_READ_RECEIPT_TOOL_IDS = frozenset(
    {
        "resource_read",
        "tool_search",
        "tool_detail",
        "prompt_get",
        "online_search",
        "run_history_search",
        "knowledge_search",
        "skill_search",
        "skill_suggest",
        "skill_chain",
        "skill_load",
        "curl_http_probe",
    }
)

#: Provider outputs occasionally put a control verb in the tool-call field.
#: These names are decisions, never callable target tools.
_CONTROL_TOOL_IDS = frozenset(
    {
        "decision",
        "execute_tools",
        "request_gate",
        "submit_claims",
        "claim_submission",
        "claim_submission_dummy",
        "record_state",
        "finish",
    }
)

_TARGET_TRANSPORT_ERROR_MARKERS = (
    "timed out",
    "timeout",
    "could not connect",
    "connection refused",
    "network is unreachable",
    "no route to host",
    "temporary failure in name resolution",
    "name or service not known",
    "context deadline exceeded",
    "curl: (7)",
    "curl: (28)",
    "status 000",
    "http=000",
)
_BROWSER_ACTION_FAILURE_MARKERS = (
    "page.fill:",
    "page.click:",
    "page.select_option:",
    "waiting for locator(",
    "waiting for selector",
    "strict mode violation",
    "element is not visible",
    "element is not attached",
    "execution context was destroyed",
)
_BROWSER_NETWORK_FAILURE_MARKERS = (
    "net::err_connection_refused",
    "net::err_name_not_resolved",
    "net::err_address_unreachable",
    "net::err_network_unreachable",
    "net::err_internet_disconnected",
    "net::err_timed_out",
)
_BROWSER_NAVIGATION_TIMEOUT = re.compile(r"page\.goto:.*timeout", re.IGNORECASE)
_TARGET_TRANSPORT_TOOL_IDS = frozenset(
    {
        "curl_http_probe",
        "http_replay",
        "http_intruder",
        "http_state_change_workflow",
        "browser_verify",
        "httpx_probe",
        "nuclei_safe_templates",
        "sqlmap_safe_probe",
        "web_login_form",
    }
)
_TARGET_UNREACHABLE_SETTLEMENT_THRESHOLD = 2
# Coverage settlement is intentionally smaller than the general update cap.
# One live run asked for 25 applicability rows plus 16 surface reviews in one
# response; the provider returned only summary counts, no typed arrays, and the
# same no-progress repair repeated until the session failed.
_MAX_COVERAGE_RECORDS_PER_TURN = 10
_MAX_CLAIMS_PER_TURN = 8
_SAFE_CLAIM_DRAFT_POLICY_VERSION = "2026-12-06.sqli-conservative-v2"
_PROOF_TAIL_TURNS = 6
_MAX_PROOF_TAIL_TURNS = 12
_MAX_PROOF_TAIL_SEGMENTS = 1
_MAX_TRANSCRIPT_TOOL_ARGUMENT_CHARS = 192
_HOST_TRANSCRIPT_COMPACT_TO_RATIO = 0.25
_PROOF_CLAIM_CHECKPOINT_INTERVAL = 8
_COVERAGE_LANE_CHECKPOINT_INTERVAL = 6
_COVERAGE_CANDIDATE_KIND_PRIORITY = {
    "input_review": 0,
    "endpoint_visit": 1,
    "mechanism": 2,
}


_STATE_CHANGE_PROOF_ACTION_CONTRACT = {
    "tool_id": "http_state_change_workflow",
    "required_phases": [
        "change",
        "post_change_readback",
        "rollback",
        "readback",
    ],
    "preflight": [
        "authenticated_session_matches_target",
        "change_effect_marker_or_independent_readback",
        "rollback_restores_same_state_path",
        "post_rollback_readback_asserts_restoration",
    ],
    "rule": (
        "A generic change response is sufficient only with assert_status and an "
        "independently verified post_change_readback. A refused or login response "
        "is never a state-change proof."
    ),
}
_CSRF_STATE_CHANGE_PROOF_ACTION_CONTRACT = {
    **_STATE_CHANGE_PROOF_ACTION_CONTRACT,
    "preflight": [
        *_STATE_CHANGE_PROOF_ACTION_CONTRACT["preflight"],
        "cross_site_http_origin",
        "ambient_session_cookie_semantics",
        "no_anti_csrf_token",
        "rollback_uses_the_same_state_oracle",
    ],
    "cross_site_origin": True,
    "session_cookie_required": True,
    "anti_csrf_token_allowed": False,
    "forbid_auto_token_injection": True,
}
_BROWSER_EXECUTION_PROOF_ACTION_CONTRACT = {
    "tool_id": "browser_verify",
    "required_action_kinds": ["expect"],
    "form_required_action_kinds": ["fill", "click", "expect"],
    "preflight": [
        "use_the_observed_get_or_post_transport",
        "bind_the_assertion_to_the_exact_payload_marker_or_allowed_script_url",
        "prefer_an_observed_allowed_script_source_when_csp_is_present",
        "treat_cookie_reads_reflection_and_network_200_as_non_execution",
    ],
    "encoding_rule": (
        "Only encode data characters. Keep parser/attribute separators such as "
        "'/', '=', and HTML tag delimiters usable; decodeURI preserves encoded "
        "reserved separators in many DOM sinks. Inspect final_url/text_sample "
        "when a payload-bound assertion is false."
    ),
}
_BOUNDED_CREDENTIAL_PROOF_ACTION_CONTRACT = {
    "tool_id": "http_intruder",
    "required_arguments": [
        "url",
        "insertion_point",
        "payloads",
        "known_valid_payload",
    ],
    "payload_policy": (
        "Use the exact observed credential endpoint. Include at least four "
        "distinct invalid candidates and one already-known accepted control in "
        "one bounded sequence; preserve a stable username/credential context."
    ),
    "preflight": [
        "target_bound_credential_endpoint",
        "known_valid_control",
        "bounded_repetition",
        "distinguishable_success_and_failure",
        "throttle_or_lockout_observation",
    ],
    "rule": (
        "A successful login on another endpoint is only a credential control. "
        "The brute-force claim remains bound to the endpoint that received the "
        "bounded repetition."
    ),
}
_HTTP_SURFACE_PROBE_ACTION_CONTRACT = {
    "tool_id": "curl_http_probe",
    "preflight": [
        "authorized_target_endpoint",
        "preserve_the_derived_directory_or_namespace_path",
        "the_target_response_not_the_URL_name_decides_exposure",
    ],
    "rule": "Probe the exact derived surface and retain the response as evidence.",
}
_SQL_DATA_ACCESS_PROOF_ACTION_CONTRACT = {
    "tool_id": "http_replay_workflow",
    "alternative_tools": ["sqlmap_safe_probe", "http_intruder"],
    "required_phases": ["control", "minimal_payload", "target_bound_readback"],
    "preflight": [
        "same_target_and_parameter_set",
        "control_vs_payload_difference",
        "database_truth_or_error_bound_to_the_target",
        "no_static_document_or_generic_length_difference",
    ],
    "rule": (
        "A reflected input or response-length delta alone is not SQL injection. "
        "Preserve a database-backed truth/error readback or a semantically "
        "interpreted bounded differential."
    ),
}
_PHASE_LABELS = frozenset(
    {"observe", "hypothesize", "validate", "exploit", "verify", "close"}
)
_SURFACE_REVIEW_DISPOSITIONS = frozenset(
    {"tested", "not_applicable", "blocked", "out_of_scope", "duplicate"}
)
_TERMINAL_SURFACE_REVIEW_DISPOSITIONS = frozenset(
    {"tested", "not_applicable", "out_of_scope", "duplicate"}
)
_SURFACE_REVIEW_DISPOSITION_ALIASES = {
    "testable": "tested",
    "testable_surface": "tested",
    "tested_surface": "tested",
    "tested_input": "tested",
    "visited": "tested",
    "reviewed": "tested",
    "verified": "tested",
    "not_applicable_surface": "not_applicable",
    "not_tested": "blocked",
    "deferred": "blocked",
    "defer": "blocked",
    "mechanism_deferred": "blocked",
    "mechanism_blocked": "blocked",
    "pending": "blocked",
    "skipped": "blocked",
    "out_of_scope_surface": "out_of_scope",
    "duplicated": "duplicate",
}
_NON_CLAIM_COVERAGE_CLASSES = frozenset(
    {
        "authentication",
        "authentication_surface",
        "coverage",
        "endpoint",
        "info",
        "information_disclosure",
        "known_cve_candidates",
        "login_interface",
        "other",
        "surface_observation",
        "target_review",
        "technology",
        "technology_context",
        "unknown",
        "unclassified",
        "waf",
    }
)
_REPORT_FIELD_KEYS = (
    "title",
    "description",
    "cwe",
    "risk_level",
    "cvss",
    "impact",
    "poc",
    "repro",
    "remediation",
)
_REPORT_FIELD_LIMITS = {
    "title": 200,
    "description": 800,
    "cwe": 120,
    "risk_level": 80,
    "impact": 800,
    "poc": 1400,
    "repro": 1400,
    "remediation": 800,
}
_REQUIRED_FINDING_REPORT_FIELDS = (
    "title",
    "description",
    "risk_level",
    "impact",
    "poc",
    "remediation",
)
_OBJECTIVE_CONTRACT_MEMORY_EXAMPLE = (
    '{"decision":"record_state","phase_label":"observe","memory_updates":[{'
    '"kind":"objective_contract","summary":"finite objective",'
    '"contract":{"effect_kind":"disclosure",'
    '"claim_classes":["info_disclosure"],'
    '"target":"<exact target URL>","method":"GET",'
    '"required_evidence_kinds":["http_response"],'
    '"success_assertions":["<observable success condition>"],'
    '"proof_channel":"<exact operator-declared proof channel>",'
    '"proof_payload_contract":{"key":"content"},'
    '"cleanup_requirements":[]}}]}'
)
_TOOL_READ_COMPLETED_STATUSES = frozenset({"success", "completed", "ok"})
_TOOL_NON_OBSERVATION_STATUSES = frozenset(
    {
        "blocked",
        "cancelled",
        "canceled",
        "invalid_arguments",
        "missing_binary",
        "not_implemented",
        "waiting_agent",
        "waiting_user",
    }
)
_HTTP_RESPONSE_STATUS_RE = re.compile(r"HTTP/\d(?:\.\d)?\s+(\d{3})")


def tool_result_observed(result: Mapping[str, Any]) -> bool:
    """Whether a tool produced a target/context observation.

    Execution status and observation availability are different facts. A
    non-zero process exit can still carry a complete HTTP response, and a 4xx
    or 5xx response is an observation even though it is not a successful
    action. Contract rejections and transport failures without a response are
    not observations. Keeping this distinction in one helper prevents each
    coverage/evidence consumer from inventing its own status allow-list.
    """

    status = str(result.get("status") or "").strip().lower()
    if status in _TOOL_READ_COMPLETED_STATUSES | {
        "partial",
        "reused_prior_result",
    }:
        return True
    if status in _TOOL_NON_OBSERVATION_STATUSES:
        return False
    summary = tool_result_summary(result, limit=4_000)
    if _HTTP_RESPONSE_STATUS_RE.search(summary):
        return True
    payload = _result_payload_mapping(result)
    for key in (
        "http_status",
        "http_status_code",
        "status_code",
        "response_status",
    ):
        try:
            code = int(payload.get(key) or 0)
        except (TypeError, ValueError):
            continue
        if 100 <= code <= 599:
            return True
    return bool(
        isinstance(payload.get("response"), Mapping)
        or str(payload.get("response_preview") or "").strip()
        or str(payload.get("body") or "").strip()
    )
_ARTIFACT_RESOURCE_PREFIX = "netsec://artifacts/"
_EVIDENCE_RESOURCE_PREFIX = "netsec://evidence/"
_MODEL_OUTPUT_TOOL_LIMITS = {
    "knowledge_search": 4_000,
    "resource_read": 3_000,
    "run_history_search": 5_000,
    "prompt_get": 4_000,
    "tool_search": 5_000,
    "tool_detail": 5_000,
    "skill_search": 4_000,
    "skill_suggest": 3_000,
    "skill_chain": 3_000,
}
_MODEL_SUMMARY_TOOL_LIMITS = {
    "curl_http_probe": 600,
    "sqlmap_safe_probe": 600,
    "browser_verify": 600,
    "ffuf_content_discovery": 600,
    "httpx_probe": 600,
    "katana_crawl": 600,
    "nuclei_safe_templates": 600,
    "nmap_scan": 600,
    "whatweb_fingerprint": 500,
}
# The transcript is cached input, not an evidence store.  Keep enough bounded
# preview for the next decision while exact bytes remain addressable through
# evidence/artifact refs.  A 4K batch budget over 117 calls in r53 accumulated
# more than 200K characters of duplicated tool output.
_TOOL_BATCH_OUTPUT_CHAR_BUDGET = 800
_MIN_TOOL_OUTPUT_CHARS = 140
_TOOL_BATCH_SUMMARY_CHAR_BUDGET = 480
_MIN_TOOL_SUMMARY_CHARS = 72
_TRANSCRIPT_GUIDANCE_MAX_CHARS = 3_000
_SOURCE_KINDS = frozenset(
    {"skill", "knowledge", "online_search", "external_mcp", "experience"}
)
_SOURCE_TOOL_KINDS = {
    "knowledge_search": "knowledge",
    "skill_search": "skill",
    "skill_suggest": "skill",
    "skill_chain": "skill",
    "skill_load": "skill",
    "run_history_search": "experience",
    "online_search": "online_search",
}
_NON_TARGET_OBSERVATION_TOOLS = frozenset(
    {
        "prompt_get",
        "resource_read",
        "run_history_search",
        "skill_chain",
        "skill_load",
        "skill_search",
        "skill_suggest",
        "skill_unload",
        "tool_detail",
        "tool_search",
    }
)
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s'\"<>(){}\[\],;|\\]+", re.IGNORECASE)
_LANDED_ARTIFACT_SEPARATOR = " -> "
_STATIC_SOURCE_PATH_SUFFIXES = (
    ".bak",
    ".dist",
    ".old",
    ".orig",
    ".save",
    ".swp",
    ".tmp",
    ".inc",
    ".md",
    ".markdown",
    ".rst",
    ".txt",
    ".adoc",
)
_LOCAL_FILESYSTEM_PREFIXES = (
    "/usr/",
    "/bin/",
    "/sbin/",
    "/tmp/",
    "/var/",
    "/root/",
)
_LOCAL_FILESYSTEM_MARKERS = (
    "/netsec/",
    "/.local/",
    "/.codex/",
    "/AppData/",
    "/artifacts/",
    "/runtime/",
    "/knowledge/objects/",
    "/site-packages/",
    "/.venv/",
)


def _copy_state_for_node(state: Any) -> Any:
    """Copy graph state containers without deep-copying raw evidence payloads.

    A long Host run carries evidence indexes and opportunity projections that can
    grow into several megabytes. Pydantic deep-copying that graph on every node
    blocks the worker GIL and turns a normal turn into an apparent stall. The
    graph already supplies a node-local state object; copy the mutable
    containers used by node updates while retaining immutable nested evidence
    rows as shared pointers. Those rows are replaced or copied before mutation.
    """

    update = state.model_copy(deep=False)
    for field_name in type(state).model_fields:
        value = getattr(state, field_name, None)
        if isinstance(value, dict):
            update.__dict__[field_name] = dict(value)
        elif isinstance(value, list):
            update.__dict__[field_name] = list(value)
        elif isinstance(value, set):
            update.__dict__[field_name] = set(value)
        elif isinstance(value, BaseModel):
            update.__dict__[field_name] = value.model_copy(deep=False)
    return update


class HostTargetLoopState(BaseModel):
    """Typed state owned by one persistent Host target session."""

    engagement_id: str
    mission_id: str = ""
    host_run_id: str
    target: str
    scope_snapshot_id: str = ""
    risk_mode: str = ""
    objective_scope: dict[str, Any] = Field(default_factory=dict)
    #: Model-authored, platform-validated terminal objective for objective-first
    #: runs. It is distinct from exploratory hypotheses and coverage debt.
    objective_contract: dict[str, Any] = Field(default_factory=dict)
    #: Successful/failed deliveries to operator-declared proof sinks.
    proof_deliveries: list[dict[str, Any]] = Field(default_factory=list)
    #: Authoritative review of an actual proof delivery against the objective
    #: contract. Platform-generated reviews are immutable to model updates.
    proof_reviews: list[dict[str, Any]] = Field(default_factory=list)
    #: Model-authored review attempts retained for audit. They never replace a
    #: platform review and cannot make an unsuccessful delivery authoritative.
    proof_review_history: list[dict[str, Any]] = Field(default_factory=list)
    #: Observed external-oracle verdicts for the adapter objective. A proof
    #: submission that reaches the configured sink is not authoritative until
    #: the adapter-declared oracle says that the submission was accepted.
    oracle_checks: list[dict[str, Any]] = Field(default_factory=list)
    completion_policy: CompletionPolicy = Field(default_factory=CompletionPolicy)
    target_graph: TargetGraph = Field(default_factory=TargetGraph)
    target_state: dict[str, Any] = Field(default_factory=dict)
    coverage_gaps: dict[str, Any] = Field(default_factory=dict)
    hypotheses: list[dict[str, Any]] = Field(default_factory=list)
    obligations: dict[str, dict[str, Any]] = Field(default_factory=dict)
    evidence_refs: list[str] = Field(default_factory=list)
    evidence_index: dict[str, dict[str, Any]] = Field(default_factory=dict)
    evidence_facts: list[dict[str, Any]] = Field(default_factory=list)
    #: Strong target-bound effects that no model-owned hypothesis or explicit
    #: disposition has consumed yet. These are triage inputs, not claims.
    evidence_opportunities: list[dict[str, Any]] = Field(default_factory=list)
    #: The live attack-surface inventory discovered from tool bytes.  Stage-1
    #: candidate surfaces are a starting map, not a ceiling: authenticated
    #: pages, API responses and crawler output extend these two lists.
    input_points: list[dict[str, Any]] = Field(default_factory=list)
    discovered_endpoints: list[dict[str, Any]] = Field(default_factory=list)
    visited_endpoints: list[str] = Field(default_factory=list)
    #: Endpoint -> methods that actually received a request. ``visited_endpoints``
    #: remains the URL-only compatibility projection; coverage decisions use
    #: this pair so a completed POST is not later reported as an unvisited GET.
    visited_endpoint_methods: dict[str, list[str]] = Field(default_factory=dict)
    #: Cumulative inventory that could not fit the bounded typed-state window.
    #: Any non-zero value is truthful partial-coverage debt, never silent loss.
    inventory_overflow: dict[str, int] = Field(default_factory=dict)
    surface_focus_streaks: dict[str, int] = Field(default_factory=dict)
    last_surface_targets: list[str] = Field(default_factory=list)
    surface_review_records: list[dict[str, Any]] = Field(default_factory=list)
    #: Model-authored risk acceptance for residual, already-observed coverage
    #: debt. The platform validates each exact debt identity and keeps the
    #: underlying debt in the canonical ledger. A deferral is not proof and may
    #: never remove the debt from reports or capability scoring.
    deferred_coverage_records: list[dict[str, Any]] = Field(default_factory=list)
    #: Tools surfaced by tool_search and not yet exercised.  This is a durable
    #: cache of the discovery result, so transcript compaction cannot turn a
    #: successful search back into "no specialist tool was available".
    tool_shortlist: list[dict[str, Any]] = Field(default_factory=list)
    #: Skill/methodology candidates returned by skill_search, skill_suggest or
    #: skill_chain.  They are durable discovery results, not executions.  A
    #: later skill_load marks the selected row so the next workboard can tell
    #: "found but never loaded" apart from "actually used".
    source_shortlist: list[dict[str, Any]] = Field(default_factory=list)
    #: Skill names observed in successful search/load facts. This is event
    #: provenance, not a claim that the skill is still resident in context.
    observed_skill_names: list[str] = Field(default_factory=list)
    tool_usage: dict[str, dict[str, Any]] = Field(default_factory=dict)
    recent_results: list[dict[str, Any]] = Field(default_factory=list)
    memory: list[dict[str, Any]] = Field(default_factory=list)
    project_memory: list[dict[str, Any]] = Field(default_factory=list)
    loaded_skills: dict[str, dict[str, Any]] = Field(default_factory=dict)
    source_usage: list[dict[str, Any]] = Field(default_factory=list)
    source_tools_used: list[str] = Field(default_factory=list)
    transcript: list[dict[str, Any]] = Field(default_factory=list)
    context_metrics: list[dict[str, Any]] = Field(default_factory=list)
    model_usage: dict[str, Any] = Field(default_factory=dict)
    subagents: dict[str, dict[str, Any]] = Field(default_factory=dict)
    subagent_messages: list[dict[str, Any]] = Field(default_factory=list)
    pending_tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    pending_gate: dict[str, Any] = Field(default_factory=dict)
    #: Sanitized model decisions are the replay unit for the next acceptance
    #: cycle. This journal is intentionally separate from the provider
    #: transcript: it can be replayed without reconstructing truncated prose or
    #: exposing raw response bodies.
    decision_journal: list[dict[str, Any]] = Field(default_factory=list)
    claim_submissions: list[dict[str, Any]] = Field(default_factory=list)
    #: Claims received from the model that could not yet reach the Judge. They
    #: remain visible until converted or superseded so a split batch cannot make
    #: a real candidate disappear from context.
    deferred_claim_drafts: list[dict[str, Any]] = Field(default_factory=list)
    applicability_records: list[dict[str, Any]] = Field(default_factory=list)
    durable_mutations: list[dict[str, Any]] = Field(default_factory=list)
    judge_feedback: list[dict[str, Any]] = Field(default_factory=list)
    last_judge_feedback: list[dict[str, Any]] = Field(default_factory=list)
    last_decision: dict[str, Any] = Field(default_factory=dict)
    phase_label: Literal[
        "observe", "hypothesize", "validate", "exploit", "verify", "close"
    ] = "observe"
    turn_index: int = 0
    budget: dict[str, Any] = Field(default_factory=dict)
    loop_condition: Literal[
        "",
        "execute_tools",
        "finish",
        "human_gate",
        "verify_claims",
        "waiting_subagent",
    ] = ""
    terminal_status: Literal[
        "",
        "finished",
        "budget_exhausted",
        "contract_repair_exhausted",
        "failed",
        "cancelled",
    ] = ""


def _record_context_metric(
    state: HostTargetLoopState,
    metric: Mapping[str, Any],
) -> None:
    """Retain bounded prompt diagnostics while model_usage keeps the totals."""

    state.context_metrics.append(dict(metric))
    if len(state.context_metrics) > _MAX_CONTEXT_METRICS:
        del state.context_metrics[:-_MAX_CONTEXT_METRICS]


@dataclass(frozen=True)
class HostTargetLoopResult:
    status: Literal[
        "finished",
        "waiting_gate",
        "budget_exhausted",
        "contract_repair_exhausted",
        "waiting_subagent",
        "cancelled",
        "superseded_duplicate",
        "failed",
    ]
    state: HostTargetLoopState
    reason: str = ""


ModelTurnCallback = Callable[
    [HostTargetLoopState],
    Mapping[str, Any],
]
ToolBatchCallback = Callable[
    [tuple[dict[str, Any], ...], HostTargetLoopState],
    Iterable[Mapping[str, Any]],
]
ClaimJudgeCallback = Callable[
    [tuple[dict[str, Any], ...], HostTargetLoopState],
    Any,
]
CheckpointCallback = Callable[[HostTargetLoopState, str], None]


def _is_transient_target_context_message(message: Any) -> bool:
    if not isinstance(message, Mapping):
        return False
    # Context snapshots explicitly persisted for provider-prefix replay are
    # conversation history, not the mutable tail of an old checkpoint. Treating
    # them as transient made a resumed process delete the cache anchor and pay
    # for the whole prompt again.
    if bool(message.get("context_replay_safe")):
        return False
    content = message.get("content")
    if not isinstance(content, str) or not content.lstrip().startswith("{"):
        return False
    try:
        value = json.loads(content)
    except (TypeError, ValueError):
        return False
    return (
        isinstance(value, Mapping)
        and str(value.get("kind") or "") == "current_target_state"
    )


def _collapse_replay_context_history(
    transcript: Iterable[Any],
) -> list[Any]:
    """Drop legacy transient tails while preserving append-only cache anchors."""

    rows: list[Any] = []
    for message in transcript:
        if _is_transient_target_context_message(message):
            continue
        rows.append(message)
    return rows


def _target_session_identity(state: HostTargetLoopState) -> dict[str, str]:
    return {
        "engagement_id": str(state.engagement_id or ""),
        "mission_id": str(state.mission_id or ""),
        "host_run_id": str(state.host_run_id or ""),
        "target": _canonical_endpoint(state.target) or str(state.target or ""),
        "scope_snapshot_id": str(state.scope_snapshot_id or ""),
        "risk_mode": str(state.risk_mode or ""),
    }


def _bind_target_session_identity(state: HostTargetLoopState) -> None:
    identity = _target_session_identity(state)
    fingerprint = hashlib.sha256(
        json.dumps(identity, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    recorded = str(state.budget.get("session_identity_fingerprint") or "")
    if recorded and recorded != fingerprint:
        raise ValueError("target_session_identity_changed")
    state.budget["session_identity_fingerprint"] = fingerprint
    state.budget["session_identity"] = identity


class HostTargetLoopRunner:
    """LangGraph runtime for one persistent Host target session.

    Model, Tool Gateway, Judge and checkpoint authority remain injected ports.
    The graph owns lifecycle routing; one runner can have at most one active
    invocation for a Host run.
    """

    def __init__(
        self,
        *,
        model_turn: ModelTurnCallback,
        execute_tools: ToolBatchCallback,
        verify_claims: ClaimJudgeCallback,
        max_turns: int = 32,
        max_settlement_turns: int = 4,
        checkpoint: CheckpointCallback | None = None,
        cancellation: ExecutionCancellation | None = None,
        checkpointer: Any | None = None,
        maintenance_callback: Callable[[HostTargetLoopState], None] | None = None,
    ) -> None:
        self.model_turn = model_turn
        self.execute_tools = execute_tools
        self.verify_claims = verify_claims
        self.max_turns = max(1, int(max_turns))
        self.max_settlement_turns = max(0, int(max_settlement_turns))
        self.checkpoint = checkpoint
        self.maintenance_callback = maintenance_callback
        self.cancellation = cancellation or ExecutionCancellation()
        self.graph = self._compile_graph(checkpointer)
        self._checkpointer = checkpointer
        self._run_lock = threading.RLock()
        self._active = False
        self._last_state: HostTargetLoopState | None = None

    def run(self, initial: HostTargetLoopState) -> HostTargetLoopResult:
        state = initial.model_copy(deep=True)
        reconcile_durable_mutation_cleanup(state)
        state.transcript = _collapse_replay_context_history(state.transcript)
        _synchronize_coverage_guidance(state)
        _bind_target_session_identity(state)
        preflight = build_host_preflight_report(
            state,
            strict=bool(state.budget.get("preflight_strict", False)),
        )
        state.budget["preflight_at_start"] = preflight.model_dump(mode="json")
        if not preflight.passed:
            failure_codes = ",".join(
                issue.code for issue in preflight.issues if issue.severity == "error"
            )
            state.terminal_status = "failed"
            state.budget["failure_reason"] = (
                "host_preflight_failed:" + (failure_codes or "unknown")
            )
            return HostTargetLoopResult(
                status="failed",
                state=state,
                reason=state.budget["failure_reason"],
            )
        _seed_settlement_claim_submissions(state)
        state = _enforce_finished_state_consistency(state)
        terminal = self._terminal_result(state)
        if terminal is not None:
            return terminal
        with self._run_lock:
            if self._active:
                return HostTargetLoopResult(
                    status="superseded_duplicate",
                    state=state,
                    reason="host_target_loop_already_active",
                )
            with _HOST_TARGET_OWNERSHIP_LOCK:
                if state.host_run_id in _ACTIVE_HOST_TARGET_RUNS:
                    return HostTargetLoopResult(
                        status="superseded_duplicate",
                        state=state,
                        reason="host_run_already_has_active_runner",
                    )
                _ACTIVE_HOST_TARGET_RUNS.add(state.host_run_id)
            self._active = True
            self._last_state = state
        try:
            graph_input = state.model_dump(mode="json")
            config = {"configurable": {"thread_id": state.host_run_id}}
            result = self.graph.invoke(graph_input, config=config)
            state = HostTargetLoopState.model_validate(dict(result or {}))
            state = _enforce_finished_state_consistency(state)
            self._last_state = state
            terminal = self._terminal_result(state)
            if terminal is not None:
                return terminal
            return HostTargetLoopResult(
                status="failed",
                state=state,
                reason="host_target_loop_stopped_without_terminal_state",
            )
        except Exception as exc:  # noqa: BLE001 - surfaced as loop failure
            state = self._last_state or state
            state.budget["failure_type"] = type(exc).__name__
            state.budget["failure_traceback"] = traceback.format_exc(limit=24)[-12_000:]
            if isinstance(exc, ExecutionCancelledError):
                return self._cancelled_result(state, exc)
            state.terminal_status = "failed"
            state.loop_condition = ""
            if isinstance(exc, ValueError):
                state.budget["failure_reason"] = str(exc)
                return HostTargetLoopResult(
                    status="failed",
                    state=state,
                    reason=str(exc),
                )
            state.budget["failure_reason"] = (
                f"host_target_loop_failed:{type(exc).__name__}:{exc}"
            )
            return HostTargetLoopResult(
                status="failed",
                state=state,
                reason=str(state.budget["failure_reason"]),
            )
        finally:
            with self._run_lock:
                self._active = False
                with _HOST_TARGET_OWNERSHIP_LOCK:
                    _ACTIVE_HOST_TARGET_RUNS.discard(state.host_run_id)

    def _compile_graph(self, checkpointer: Any | None) -> Any:
        try:
            from langgraph.graph import END, START, StateGraph
        except ImportError as exc:  # pragma: no cover - dependency guard
            raise RuntimeError(
                "LangGraph is required for the persistent Host target loop"
            ) from exc

        graph = StateGraph(HostTargetLoopState)
        graph.add_node(INITIALIZE, self._initialize_node)
        graph.add_node(AGENT_TURN, self._agent_turn_node)
        graph.add_node(TOOL_ACTIONS, self._tool_actions_node)
        graph.add_node(HUMAN_GATE, self._human_gate_node)
        graph.add_node(VERIFY_CLAIMS, self._verify_claims_node)
        graph.add_node(FINISH, self._finish_node)
        graph.add_node("budget_exhausted", self._budget_node)
        graph.add_node(
            "contract_repair_exhausted",
            self._contract_repair_exhausted_node,
        )
        graph.add_node("cancelled", self._cancelled_node)
        graph.add_edge(START, INITIALIZE)
        graph.add_conditional_edges(
            INITIALIZE,
            self._route_from_initialize,
            {
                AGENT_TURN: AGENT_TURN,
                VERIFY_CLAIMS: VERIFY_CLAIMS,
                "budget_exhausted": "budget_exhausted",
            },
        )
        graph.add_conditional_edges(
            AGENT_TURN,
            self._route_from_agent_turn,
            {
                AGENT_TURN: AGENT_TURN,
                TOOL_ACTIONS: TOOL_ACTIONS,
                HUMAN_GATE: HUMAN_GATE,
                VERIFY_CLAIMS: VERIFY_CLAIMS,
                FINISH: FINISH,
                "budget_exhausted": "budget_exhausted",
                "contract_repair_exhausted": "contract_repair_exhausted",
            },
        )
        graph.add_conditional_edges(
            TOOL_ACTIONS,
            self._route_to_next_turn,
            {
                AGENT_TURN: AGENT_TURN,
                FINISH: FINISH,
                "budget_exhausted": "budget_exhausted",
                "contract_repair_exhausted": "contract_repair_exhausted",
                "waiting_subagent": END,
            },
        )
        graph.add_edge(HUMAN_GATE, END)
        graph.add_conditional_edges(
            VERIFY_CLAIMS,
            self._route_to_next_turn,
            {
                AGENT_TURN: AGENT_TURN,
                FINISH: FINISH,
                "budget_exhausted": "budget_exhausted",
                "contract_repair_exhausted": "contract_repair_exhausted",
            },
        )
        graph.add_edge(FINISH, END)
        graph.add_edge("budget_exhausted", END)
        graph.add_edge("contract_repair_exhausted", END)
        graph.add_edge("cancelled", END)
        return graph.compile(checkpointer=checkpointer) if checkpointer else graph.compile()

    def _initialize_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        ensure_hypothesis_obligations(state)
        self._remember(state)
        self._save_checkpoint(state, INITIALIZE)
        return state.model_dump(mode="json")

    def _agent_turn_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        self._remember(state)
        self.cancellation.raise_if_cancelled()
        if (
            state.loop_condition == "execute_tools"
            and _claim_finalization_deadline_blocks_tools(
                state,
                effective_turn_limit=self._effective_turn_limit(state),
            )
        ):
            _record_claim_finalization_rejection(state)
            state.pending_tool_calls = []
            state.loop_condition = ""
        elif (
            state.loop_condition == "execute_tools"
            and _mandatory_proof_deadline_blocks_turn(state)
        ):
            _record_mandatory_proof_deadline_rejection(state)
            state.pending_tool_calls = []
            state.loop_condition = ""
        if (
            not state.loop_condition
            and not state.pending_tool_calls
            and not bool(state.budget.get("settlement_mode"))
            and not bool(state.budget.get("claim_repair_active"))
            and _seed_ready_claim_submissions(state)
        ):
            # Evidence conversion is a platform contract, not a prompt-memory
            # test. Once a typed proof plan is claim-ready, route its narrow
            # conservative draft to the Judge before asking the model for
            # another unrelated exploration turn. The Judge remains the sole
            # verdict authority; this only prevents already-proven evidence
            # from disappearing because the model forgot to transcribe it.
            self._remember(state)
            self._save_checkpoint(state, AGENT_TURN)
            return state.model_dump(mode="json")
        if state.loop_condition:
            return state.model_dump(mode="json")
        if bool(state.budget.get("settlement_mode")):
            used = _non_negative_int(
                state.budget.get("settlement_model_calls_used")
            )
            limit = _non_negative_int(
                state.budget.get("settlement_model_call_limit")
            )
            if limit and used >= limit:
                update = _copy_state_for_node(state)
                update.terminal_status = "budget_exhausted"
                update.loop_condition = ""
                update.budget["exhausted_reason"] = str(
                    update.budget.get("proof_budget_handoff_reason")
                    or "settlement_model_call_limit"
                )
                # terminal_status and terminal_reason are one atomic reading.
                # A prior coverage-contract failure must not survive after the
                # settlement model-call guard closes the run as a budget stop.
                update.budget["terminal_reason"] = update.budget["exhausted_reason"]
                update.budget["coverage_disposition"] = (
                    "partial_after_settlement_model_call_limit"
                )
                _terminalize_unresolved_obligations(
                    update,
                    reason="settlement_model_call_limit",
                )
                self._remember(update)
                self._save_checkpoint(update, "budget_exhausted")
                return update.model_dump(mode="json")
            state.budget["settlement_model_calls_used"] = used + 1
        state, _compaction = compact_host_target_transcript(
            state,
            # The durable workboard is the source of truth; the generic chat
            # transcript is only a cache. Compact infrequently and leave enough
            # runway after a rewrite; raising this ratio brings the next
            # cache-destructive compaction sooner without reducing total input.
            compact_to_ratio=_HOST_TRANSCRIPT_COMPACT_TO_RATIO,
        )
        state = _copy_state_for_node(state)
        _prepare_turn_guidance(state)
        self._remember(state)
        try:
            turn = dict(self.model_turn(state) or {})
        except ValueError as exc:
            update = self._model_contract_repair_state(state, {}, exc)
            self._remember(update)
            self._save_checkpoint(update, AGENT_TURN)
            return update.model_dump(mode="json")
        if self.cancellation.cancelled:
            update = _copy_state_for_node(state)
            update.turn_index += 1
            update.loop_condition = ""
            prompt_metrics = turn.get("_host_target_prompt_metrics")
            if isinstance(prompt_metrics, Mapping):
                _record_context_metric(update, prompt_metrics)
            model_usage = (
                turn.get("_host_target_model_usage")
                or turn.get("usage")
            )
            if isinstance(model_usage, Mapping):
                update.model_usage = _merge_model_usage(
                    update.model_usage,
                    model_usage,
                )
            self._remember(update)
            self.cancellation.raise_if_cancelled()
        try:
            update, _condition = validate_agent_decision_turn(state, turn)
        except (TypeError, ValueError) as exc:
            contract_error = (
                ValueError(
                    f"model_output_type_error:{type(exc).__name__}:{exc}"
                )
                if isinstance(exc, TypeError)
                else exc
            )
            update = self._model_contract_repair_state(
                state,
                turn,
                contract_error,
            )
        # The proof budget can end on a no-tool turn (typically submit_claims
        # or record_state).  Previously the settlement handoff was only
        # evaluated after TOOL_ACTIONS, so those final turns fell straight
        # through to max_turns_exhausted even though closure needed one more
        # model turn.  Enter the separate settlement budget at the same
        # validated boundary for every decision; pending tool calls from the
        # final proof turn still run once before the tool-free handoff.
        if update.loop_condition != "execute_tools":
            self._enter_settlement_after_proof_budget(update)
        self._remember(update)
        self._save_checkpoint(update, AGENT_TURN)
        return update.model_dump(mode="json")

    def _tool_actions_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        self._remember(state)
        self.cancellation.raise_if_cancelled()
        prior_resource_uris = _resource_read_uris_from_receipts(state)
        prior_recent_results = tuple(state.recent_results[-12:])
        allowed_calls, blocked_calls = _bounded_resource_read_batch(
            state,
            state.pending_tool_calls,
        )
        model_results = tuple(
            {
                **dict(row),
                "turn_index": state.turn_index,
            }
            for row in self.execute_tools(
                tuple(allowed_calls),
                state,
            )
            if isinstance(row, Mapping)
        )
        # Only the model-authored call batch is executable. Discovery surfaces
        # are projected into the workboard; the platform does not silently select
        # additional target actions on the model's behalf.
        results = model_results + tuple(blocked_calls)
        calls_by_id = {
            str(call.get("call_id") or call.get("id") or ""): call
            for call in allowed_calls
            if isinstance(call, Mapping)
        }
        annotated_results: list[dict[str, Any]] = []
        for result in results:
            row = dict(result)
            call = calls_by_id.get(str(row.get("call_id") or ""))
            if call is not None:
                control = _execution_observation_control(row, call)
                if control:
                    row["observation_control"] = control
                    if control.get("fresh_observation") or (
                        str(control.get("reuse_policy") or "") == "refresh"
                    ):
                        row["intentional_refresh"] = True
            annotated_results.append(row)
        results = tuple(annotated_results)
        update = _copy_state_for_node(state)
        update.recent_results.extend(results)
        _record_read_receipts(update, results)
        resource_reads = sum(
            1
            for row in results
            if str(row.get("tool_id") or "") == "resource_read"
            and tool_result_observed(row)
        )
        if resource_reads:
            update.budget["resource_reads_used"] = (
                _non_negative_int(update.budget.get("resource_reads_used"))
                + resource_reads
            )
        update.budget["resource_reads_remaining"] = max(
            0,
            _MAX_HOST_RESOURCE_READS
            - _non_negative_int(update.budget.get("resource_reads_used")),
        )
        update.budget["tool_calls_used"] = (
            int(update.budget.get("tool_calls_used") or 0) + len(results)
        )
        if bool(update.budget.get("claim_repair_active")):
            update.budget["claim_repair_tool_turns_remaining"] = max(
                0,
                _non_negative_int(
                    update.budget.get("claim_repair_tool_turns_remaining")
                )
                - 1,
            )
            update.budget["claim_repair_tool_calls_remaining"] = max(
                0,
                _non_negative_int(
                    update.budget.get("claim_repair_tool_calls_remaining")
                )
                - len(results),
            )
            update.budget["claim_repair_active"] = (
                _non_negative_int(
                    update.budget.get("claim_repair_tool_turns_remaining")
                )
                > 0
                and _non_negative_int(
                    update.budget.get("claim_repair_tool_calls_remaining")
                )
                > 0
            )
        target_unreachable = _record_target_reachability_outcomes(update, results)
        for result in results:
            _merge_subagent_result(update, result)
            _merge_capability_result(update, result)
            _merge_source_shortlist(update, result)
            _record_tool_usage(update, result)
            _merge_tool_shortlist(update, result)
            _record_durable_mutation_outcome(update, result)
            _record_proof_deliveries(update, (result,))
            _record_oracle_checks(update, (result,))
            _merge_successful_transaction_coverage(update, result)
            if _is_target_observation_result(result):
                _merge_target_observations(update, result)
                _merge_observed_surface(update, result)
                _merge_exercised_input_coverage(update, result)
            _merge_successful_login_coverage(update, result)
        # Compose the model-facing preview from typed facts, so the model does
        # not need a second resource_read just to rediscover the effect of the
        # request it just made.
        _record_typed_evidence_facts(
            update,
            results,
            history=prior_recent_results,
        )
        _record_tool_repair_facts(update, results)
        reconciled_cleanup = reconcile_durable_mutation_cleanup(update)
        if reconciled_cleanup:
            update.memory.append(
                {
                    "kind": "durable_mutation_cleanup_reconciled",
                    "count": reconciled_cleanup,
                    "turn_index": update.turn_index,
                }
            )
        _record_evidence_opportunities(update, results)
        transcript_results = tuple(
            {
                **dict(result),
                "typed_evidence_facts": _typed_evidence_fact_preview(
                    update,
                    result,
                ),
            }
            for result in results
        )
        update.transcript.extend(_tool_transcript_messages(transcript_results))
        _append_action_reflexion_checkpoint(update, results)
        _record_browser_no_effect_attempts(update, results)
        _record_artifact_read_efficiency(
            update,
            results,
            prior_resource_uris=prior_resource_uris,
        )
        update.recent_results = [
            _compact_durable_tool_result(result)
            for result in update.recent_results[-_MAX_RECENT_RESULTS:]
        ]
        update.subagent_messages = update.subagent_messages[-_MAX_SUBAGENT_MESSAGES:]
        if target_unreachable:
            self._enter_settlement_after_proof_budget(
                update,
                force=True,
                reason="target_unreachable",
            )
        # The proof budget and settlement budget are separate by design.  If
        # the final proving turn ends with tool work (the common path when a
        # large validation batch was launched), transition here before routing
        # so the next model turn can submit Judge-ready claims or finish with
        # coverage dispositions instead of terminating at max_turns.
        self._enter_settlement_after_proof_budget(update)
        if (
            not bool(update.budget.get("settlement_mode"))
            and open_obligation_ids(update)
            and update.turn_index > 0
            and update.turn_index % _PROOF_CLAIM_CHECKPOINT_INTERVAL == 0
            and _non_negative_int(
                update.budget.get("claim_checkpoint_turn")
            )
            != update.turn_index
        ):
            update.budget["claim_checkpoint_turn"] = update.turn_index
            update.transcript.append(
                {
                    "role": "user",
                    "content": json.dumps(
                        {
                            "kind": "proof_claim_checkpoint",
                            "instruction": (
                                "Review every open obligation now. Submit a Judge claim "
                                "immediately for each obligation whose evidence criteria "
                                "are met; for every other obligation, name only the exact "
                                "missing evidence and the next targeted test. Do not wait "
                                "for the proof budget before submitting completed claims."
                            ),
                            "open_obligation_ids": list(open_obligation_ids(update))[:32],
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                }
            )
        _synchronize_coverage_guidance(update)
        update.evidence_refs = list(
            dict.fromkeys(
                (
                    *update.evidence_refs,
                    *(
                        evidence_ref
                        for result in results
                        for evidence_ref in _string_values(
                            result.get("evidence_refs")
                            or result.get("evidence_ref")
                        )
                    ),
                )
            )
        )
        for result in results:
            direct_evidence_refs = set(
                _string_values(
                    result.get("evidence_refs")
                    or result.get("evidence_ref")
                )
            )
            for record in result.get("evidence_records") or ():
                if not isinstance(record, Mapping):
                    continue
                evidence_id = str(
                    record.get("evidence_id") or record.get("id") or ""
                ).strip()
                if evidence_id:
                    evidence_record = dict(record)
                    if (
                        tool_result_observed(result)
                        and evidence_id in direct_evidence_refs
                    ):
                        # A successful tool call returned this observation to
                        # the agent in the same turn.  It is not an unread
                        # citation merely because its raw artifact has not been
                        # opened a second time with resource_read.
                        evidence_record["agent_read"] = True
                    update.evidence_index[evidence_id] = evidence_record
            if str(result.get("tool_id") or "") == "resource_read":
                arguments = (
                    result.get("request_arguments")
                    if isinstance(result.get("request_arguments"), Mapping)
                    else {}
                )
                uri = str(arguments.get("uri") or "").strip()
                explicit_refs = direct_evidence_refs
                normalized_uris = _artifact_uri_aliases(uri)
                evidence_uri_id = _evidence_uri_id(uri)
                for evidence_id, record in update.evidence_index.items():
                    artifact_uri = str(
                        record.get("artifact_uri") or ""
                    ).strip().replace("\\", "/").lstrip("/")
                    if (
                        (
                            tool_result_observed(result)
                            and evidence_id in explicit_refs
                        )
                        or (
                            tool_result_observed(result)
                            and artifact_uri in normalized_uris
                        )
                        or (
                            tool_result_observed(result)
                            and evidence_id == evidence_uri_id
                        )
                    ):
                        record["agent_read"] = True
        _trim_evidence_index(update)
        update.pending_tool_calls = []
        update.loop_condition = ""
        if any(str(result.get("status") or "") == "waiting_agent" for result in results):
            update.loop_condition = "waiting_subagent"
        self._remember(update)
        # Preserve real observations even when cancellation arrived immediately
        # after the gateway returned.
        self.cancellation.raise_if_cancelled()
        self._save_checkpoint(update, TOOL_ACTIONS)
        return update.model_dump(mode="json")

    def _model_contract_repair_state(
        self,
        state: HostTargetLoopState,
        turn: Mapping[str, Any],
        error: ValueError,
    ) -> HostTargetLoopState:
        update = _copy_state_for_node(state)
        # A JSON-only repair is a one-turn escape hatch, not a sticky mode.
        # Leaving it set after another malformed response prevented the next
        # repair from gathering the target evidence it had just requested and
        # produced alternating no-tool contract failures.
        update.budget.pop("contract_repair_without_tools", None)
        update.budget.pop("claim_submit_repair_active", None)
        update.budget.pop("claim_submit_repair_obligation_ids", None)
        update.budget.pop("claim_submit_repair_opportunity_ids", None)
        signature = _model_contract_failure_signature(str(error))
        workflow_correction = _is_workflow_correction_error(str(error))
        failures = int(update.budget.get("model_contract_failures") or 0)
        if workflow_correction:
            update.budget["workflow_correction_count"] = (
                int(update.budget.get("workflow_correction_count") or 0) + 1
            )
            update.budget["last_workflow_correction_signature"] = signature
        else:
            failures += 1
        # The repair allowance is consecutive failures since the last valid
        # decision, regardless of which malformed shape the provider emitted.
        # Alternating signatures used to reset this counter and let one session
        # burn an unbounded number of repair turns. Lifetime failure count stays
        # as telemetry; it is not a termination gate because a long session may
        # recover repeatedly while still producing valid evidence.
        prior_consecutive = int(
            update.budget.get("consecutive_model_contract_failures") or 0
        )
        consecutive = prior_consecutive + 1
        update.budget["model_contract_failures"] = failures
        update.budget["consecutive_model_contract_failures"] = consecutive
        if workflow_correction:
            update.budget.pop("model_contract_failure_signature", None)
        else:
            update.budget["model_contract_failure_signature"] = signature
        signature_counts = dict(
            update.budget.get("model_contract_failure_signature_counts") or {}
        )
        signature_count = _non_negative_int(signature_counts.get(signature)) + 1
        signature_counts[signature] = signature_count
        update.budget["model_contract_failure_signature_counts"] = signature_counts
        if (
            not workflow_correction
            and bool(update.budget.get("settlement_mode"))
            and signature_count >= 2
        ):
            # A settlement cannot keep alternating malformed outputs forever.
            # The first occurrence receives the ordinary typed correction; a
            # second occurrence of the exact same failure shape closes the
            # frozen-tool session as a truthful partial result with every debt
            # and evidence-ready identity retained.
            _mark_settlement_truthful_partial(
                update,
                turn=turn,
                reason="repeated_settlement_contract_failure_shape",
            )
            update.budget["contract_repeated_shape_closed_count"] = (
                _non_negative_int(
                    update.budget.get("contract_repeated_shape_closed_count")
                )
                + 1
            )
            update.budget["contract_repeated_shape_closed_signature"] = signature
            update.loop_condition = FINISH
            self._remember(update)
            self._save_checkpoint(update, AGENT_TURN)
            return update
        claim_repair_ids: list[str] = list(
            dict.fromkeys(
                str(item)
                for item in update.budget.get("claim_repair_obligation_ids") or ()
                if str(item)
            )
        ) if bool(update.budget.get("claim_repair_active")) else []
        if "claim_lane_evidence_missing:" in str(error):
            message = str(error)
            error_claim_ids: list[str] = []
            prefix = "claim_lane_evidence_missing:"
            encoded = message.split(prefix, 1)[1] if prefix in message else ""
            try:
                payload = json.loads(encoded)
            except (TypeError, ValueError):
                payload = {}
            if isinstance(payload, Mapping):
                error_claim_ids = [
                    str(row.get("obligation_id") or "")
                    for row in payload.get("deferred_claims") or ()
                    if isinstance(row, Mapping)
                    and str(row.get("obligation_id") or "")
                ]
            claim_repair_ids = list(
                dict.fromkeys(
                    (
                        *claim_repair_ids,
                        *error_claim_ids,
                        *[
                            obligation_id
                            for obligation_id in update.obligations
                            if f":{obligation_id}:" in message
                            or message.endswith(f":{obligation_id}")
                        ],
                    )
                )
            )
            hard_repair_ids = _record_claim_contract_failures(
                update,
                claim_repair_ids,
            )
            terminalized_claim_ids = set(
                _string_values(
                    update.budget.get("claim_contract_terminalized_ids")
                )
            )
            claim_repair_ids = [
                obligation_id
                for obligation_id in claim_repair_ids
                if obligation_id not in terminalized_claim_ids
            ]
            if claim_repair_ids:
                if bool(update.budget.get("settlement_mode")):
                    closed = _terminalize_unresolved_obligations(
                        update,
                        reason="proof_budget_exhausted_before_required_lane_evidence",
                        obligation_ids=claim_repair_ids,
                    )
                    update.budget["claim_repair_active"] = False
                    update.budget["claim_repair_tool_turns_remaining"] = 0
                    update.budget["claim_repair_tool_calls_remaining"] = 0
                    update.budget.pop("claim_repair_obligation_ids", None)
                    update.memory.append(
                        {
                            "kind": "settlement_claim_repair_closed",
                            "obligation_ids": list(closed),
                            "reason": (
                                "settlement cannot reopen target tools for missing "
                                "proof-lane evidence"
                            ),
                            "turn_index": update.turn_index,
                        }
                    )
                elif hard_repair_ids:
                    # The model has already attempted the same obligation with
                    # incompatible claim scope at least twice. Switch from a
                    # free-form repair loop to one bounded exact-draft decision.
                    # The platform does not accept the draft; the model must still
                    # submit or reject it explicitly.
                    update.budget["claim_repair_active"] = False
                    update.budget["claim_repair_tool_turns_remaining"] = 0
                    update.budget["claim_repair_tool_calls_remaining"] = 0
                    update.budget["claim_submit_repair_active"] = True
                    update.budget["claim_submit_repair_obligation_ids"] = sorted(
                        hard_repair_ids
                    )
                    update.budget["claim_submit_repair_opportunity_ids"] = []
                    update.budget["contract_repair_without_tools"] = True
                    update.memory.append(
                        {
                            "kind": "claim_contract_exact_draft_repair",
                            "obligation_ids": sorted(hard_repair_ids),
                            "turn_index": update.turn_index,
                        }
                    )
                else:
                    update.budget["claim_repair_active"] = True
                    # Missing proof-lane evidence requires target tools.  A stale
                    # no-tool repair flag from an unrelated malformed response
                    # otherwise traps the model in JSON-only turns that cannot
                    # produce the requested evidence.
                    update.budget.pop("contract_repair_without_tools", None)
                    update.budget["claim_repair_obligation_ids"] = claim_repair_ids
                    update.budget["claim_repair_tool_turns_remaining"] = max(
                        2,
                        _non_negative_int(
                            update.budget.get("claim_repair_tool_turns_remaining")
                        ),
                    )
                    update.budget["claim_repair_tool_calls_remaining"] = max(
                        8,
                        _non_negative_int(
                            update.budget.get("claim_repair_tool_calls_remaining")
                        ),
                    )
                    update.memory.append(
                        {
                            "kind": "claim_lane_repair_started",
                            "obligation_ids": claim_repair_ids,
                            "reason": (
                                "claim requires proof-lane evidence before Judge submission"
                            ),
                            "turn_index": update.turn_index,
                        }
                    )
        tracks_coverage_repair = any(
            marker in str(error) for marker in _COVERAGE_CONTRACT_REPAIR_MARKERS
        )
        repair_cycles_without_progress = 0
        if tracks_coverage_repair:
            ledger_fingerprint = hashlib.sha256(
                (
                    _coverage_ledger_signature(update)
                    + "|"
                    + _typed_work_ledger_signature(update)
                    + "|"
                    + str(len(open_obligation_ids(update)))
                ).encode("utf-8")
            ).hexdigest()
            previous_ledger_fingerprint = str(
                update.budget.get("contract_repair_ledger_fingerprint") or ""
            )
            repair_cycles_without_progress = (
                int(
                    update.budget.get(
                        "contract_repair_cycles_without_ledger_progress"
                    )
                    or 0
                )
                + 1
                if previous_ledger_fingerprint == ledger_fingerprint
                else 1
            )
            update.budget["contract_repair_ledger_fingerprint"] = (
                ledger_fingerprint
            )
            update.budget[
                "contract_repair_cycles_without_ledger_progress"
            ] = repair_cycles_without_progress
        else:
            update.budget.pop("contract_repair_ledger_fingerprint", None)
            update.budget.pop(
                "contract_repair_cycles_without_ledger_progress", None
            )
        repair_loop_exhausted = (
            tracks_coverage_repair
            and repair_cycles_without_progress
            >= _MAX_REPAIR_CYCLES_WITHOUT_LEDGER_PROGRESS
        )
        if (
            consecutive > _MAX_MODEL_CONTRACT_REPAIRS
            or repair_loop_exhausted
        ):
            if claim_repair_ids:
                # A single claim whose proof lane is unavailable must not
                # terminate the whole target session.  Keep it open as
                # ``testing``, record the bounded cooldown, and let the model
                # explore other observed inputs/endpoints.  New typed evidence
                # can promote it back to ready_for_claim later.
                for obligation_id in claim_repair_ids:
                    row = update.obligations.get(obligation_id)
                    if isinstance(row, dict):
                        row["status"] = "testing"
                        row["ready_for_claim"] = False
                        row["claim_repair_deferred_at_turn"] = update.turn_index
                        row["claim_repair_deferred_reason"] = _bounded_text(
                            str(error),
                            limit=600,
                        )
                update.budget["claim_repair_active"] = False
                update.budget.pop("claim_repair_obligation_ids", None)
                update.budget["claim_repair_tool_turns_remaining"] = 0
                update.budget["claim_repair_tool_calls_remaining"] = 0
                update.budget["claim_repair_deferred_obligation_ids"] = list(
                    claim_repair_ids
                )
                update.budget["claim_lane_cooldown_until_turn"] = (
                    update.turn_index + 4
                )
                update.budget["claim_lane_deferred_reason"] = _bounded_text(
                    str(error),
                    limit=600,
                )
                update.transcript.append(
                    {
                        "role": "user",
                        "content": json.dumps(
                            {
                                "kind": "claim_lane_deferred",
                                "obligation_ids": list(claim_repair_ids),
                                "cooldown_until_turn": update.turn_index + 4,
                                "instruction": (
                                    "Do not resubmit these claims from the same evidence. "
                                    "Continue other observed target surfaces and only retry "
                                    "after producing the missing typed proof-lane evidence."
                                ),
                            },
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                    }
                )
                update.memory.append(
                    {
                        "kind": "claim_repair_deferred",
                        "obligation_ids": list(claim_repair_ids),
                        "reason": "proof lane unavailable; preserve session breadth",
                        "turn_index": update.turn_index,
                    }
                )
                self._remember(update)
                self._save_checkpoint(update, AGENT_TURN)
                return update
            all_open_obligation_ids = open_obligation_ids(update)
            recovery_count = _non_negative_int(
                update.budget.get("contract_recovery_count")
            )
            if (
                all_open_obligation_ids
                and recovery_count < _MAX_CONTRACT_RECOVERY_CYCLES
                and not bool(update.budget.get("settlement_mode"))
            ):
                # Provider-side malformed output is not proof failure. Start a
                # fresh bounded recovery cycle with tools enabled while keeping
                # all durable evidence and open obligations intact. If the same
                # failure pattern survives every recovery cycle, the normal
                # fail-closed terminal still applies.
                update.budget["contract_recovery_count"] = recovery_count + 1
                update.budget["contract_recovery_mode"] = "provider_native_retry"
                update.budget["contract_recovery_reason"] = signature
                update.budget.pop("consecutive_model_contract_failures", None)
                update.budget.pop("model_contract_failure_signature", None)
                update.budget.pop("contract_repair_without_tools", None)
                update.pending_tool_calls = []
                update.pending_gate = {}
                update.turn_index += 1
                update.loop_condition = ""
                update.transcript.append(
                    {
                        "role": "user",
                        "content": json.dumps(
                            {
                                "kind": "contract_recovery_checkpoint",
                                "recovery_cycle": recovery_count + 1,
                                "max_recovery_cycles": _MAX_CONTRACT_RECOVERY_CYCLES,
                                "last_failure_signature": signature,
                                "open_obligation_ids": all_open_obligation_ids,
                                "instruction": (
                                    "Recovery cycle: return exactly one concise provider-native "
                                    "tool call or one valid control decision. Do not replay the "
                                    "malformed response. Preserve all existing evidence and "
                                    "continue an open proof obligation or submit an existing "
                                    "evidence-ready claim."
                                ),
                            },
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                    }
                )
                update.memory.append(
                    {
                        "kind": "contract_recovery_started",
                        "failure_signature": signature,
                        "recovery_cycle": recovery_count + 1,
                        "turn_index": update.turn_index,
                    }
                )
                self._remember(update)
                self._save_checkpoint(update, AGENT_TURN)
                return update
            # Coverage bookkeeping must not turn an otherwise terminal proof
            # session into a runtime failure. Once every obligation has a
            # Judge-owned terminal state, exhaustion of a repair loop is a
            # settlement outcome: finish only when every frontier is clean,
            # otherwise preserve the unresolved coverage debt as a distinct
            # contract-repair outcome rather than a token/turn budget stop.
            if not open_obligation_ids(update):
                objective_outcome = objective_contract_outcome(update)
                if (
                    bool(update.objective_scope.get("benchmark_mode"))
                    and not bool(objective_outcome.get("satisfied"))
                ):
                    update.terminal_status = "contract_repair_exhausted"
                    update.loop_condition = ""
                    update.budget["terminal_reason"] = (
                        "benchmark_objective_contract_repair_exhausted"
                    )
                    update.budget["exhausted_reason"] = (
                        "benchmark_objective_contract_repair_exhausted"
                    )
                    update.budget["coverage_disposition"] = (
                        "failed_before_objective_completion"
                    )
                    update.budget["settlement_forced_finish_reason"] = (
                        f"{type(error).__name__}:{error}"
                    )
                    update.memory.append(
                        {
                            "kind": "benchmark_objective_contract_repair_stopped",
                            "reason": "objective_not_satisfied",
                            "objective_status": str(
                                objective_outcome.get("status") or "open"
                            ),
                            "detail": _bounded_text(str(error), limit=600),
                            "turn_index": update.turn_index,
                        }
                    )
                    self._remember(update)
                    self._save_checkpoint(update, "contract_repair_exhausted")
                    return update
                unresolved_coverage = unresolved_coverage_requirements(update)
                unreviewed_units = unreviewed_applicability_units(update)
                unvisited_endpoints = unvisited_surface_endpoints(update)
                coverage_debt = bool(
                    unresolved_coverage
                    or unreviewed_units
                    or unvisited_endpoints
                )
                update.terminal_status = (
                    "contract_repair_exhausted" if coverage_debt else "finished"
                )
                update.loop_condition = FINISH if not coverage_debt else ""
                update.budget["coverage_disposition"] = (
                    "partial_after_coverage_contract_repairs"
                    if coverage_debt
                    else "terminal_after_coverage_contract_repairs"
                )
                update.budget["settlement_forced_finish_reason"] = (
                    f"{type(error).__name__}:{error}"
                )
                update.budget["settlement_unresolved_coverage_requirements"] = list(
                    unresolved_coverage
                )
                update.budget["settlement_unreviewed_units"] = list(
                    unreviewed_units
                )
                update.budget["settlement_unvisited_endpoints"] = list(
                    unvisited_endpoints
                )
                if coverage_debt:
                    update.budget["terminal_reason"] = (
                        "coverage_contract_repair_exhausted"
                    )
                    update.budget["exhausted_reason"] = (
                        "coverage_contract_repair_exhausted"
                    )
                update.memory.append(
                    {
                        "kind": "coverage_contract_repair_forced_settlement",
                        "reason": "obligations_terminal_but_coverage_contract_failed",
                        "detail": _bounded_text(str(error), limit=600),
                        "unresolved_coverage_count": len(unresolved_coverage),
                        "unreviewed_unit_count": len(unreviewed_units),
                        "unvisited_endpoint_count": len(unvisited_endpoints),
                    }
                )
                self._remember(update)
                self._save_checkpoint(
                    update,
                    "contract_repair_exhausted" if coverage_debt else FINISH,
                )
                return update
            if bool(update.budget.get("settlement_mode")):
                unresolved_obligation_ids = _terminalize_unresolved_obligations(
                    update,
                    reason="settlement_contract_repair_exhausted",
                )
                # Contract-repair exhaustion is an end of work, not a failed
                # proof session. Route through the normal finish node so report
                # and projection semantics expose a truthful partial session
                # instead of converting twelve accepted findings into a runtime
                # infrastructure failure.
                update.terminal_status = "finished"
                update.budget["terminal_reason"] = "settlement_contract_repair_exhausted"
                update.loop_condition = FINISH
                update.budget["coverage_disposition"] = (
                    "partial_after_settlement_contract_repairs"
                )
                update.budget["settlement_contract_repair_partial_finish"] = True
                update.budget["exhausted_reason"] = (
                    "settlement_contract_repair_exhausted"
                )
                update.budget["settlement_forced_finish_reason"] = (
                    f"{type(error).__name__}:{error}"
                )
                update.budget["settlement_unresolved_obligation_ids"] = list(
                    unresolved_obligation_ids
                )
                update.memory.append(
                    {
                        "kind": "settlement_forced_finish",
                        "reason": "settlement_records_exhausted_contract_repairs",
                        "detail": _bounded_text(str(error), limit=600),
                        "unresolved_obligation_ids": list(unresolved_obligation_ids),
                    }
                )
                self._remember(update)
                self._save_checkpoint(update, FINISH)
                return update
            update.terminal_status = "contract_repair_exhausted"
            update.budget["terminal_reason"] = (
                "contract_repair_loop_no_progress"
                if repair_loop_exhausted
                else "coverage_contract_repair_exhausted"
            )
            update.loop_condition = ""
            update.budget["coverage_disposition"] = (
                "partial_after_contract_repair_no_ledger_progress"
                if repair_loop_exhausted
                else "partial_after_total_contract_repair_limit"
            )
            update.budget["exhausted_reason"] = (
                "contract_repair_loop_no_progress"
                if repair_loop_exhausted
                else "coverage_contract_repair_exhausted"
            )
            update.budget["settlement_forced_finish_reason"] = (
                f"{type(error).__name__}:{error}"
            )
            update.memory.append(
                {
                    "kind": "contract_repair_loop_stopped",
                    "reason": (
                        "no coverage or typed-work ledger progress"
                        if repair_loop_exhausted
                        else "coverage contract repair budget exhausted"
                    ),
                    "cycles": repair_cycles_without_progress,
                    "failure_signature": signature,
                    "turn_index": update.turn_index,
                }
            )
            self._remember(update)
            self._save_checkpoint(update, "contract_repair_exhausted")
            return update
        update.turn_index += 1
        update.loop_condition = ""
        # context_metrics retains the prompt fingerprint.  The context itself is
        # regenerated from typed state on every turn; appending old mutable
        # snapshots made each subsequent prompt carry two copies of the workboard.
        prompt_metrics = turn.get("_host_target_prompt_metrics")
        if isinstance(prompt_metrics, Mapping):
            _record_context_metric(update, prompt_metrics)
        model_usage = turn.get("_host_target_model_usage") or turn.get("usage")
        if isinstance(model_usage, Mapping):
            update.model_usage = _merge_model_usage(
                update.model_usage,
                model_usage,
            )
        _record_context_metric(
            update,
            {
                "kind": "model_contract_repair",
                "turn_index": update.turn_index,
                "attempt": consecutive,
                "max_attempts": _MAX_MODEL_CONTRACT_REPAIRS,
                "total_failures": failures,
                "failure_signature": signature,
                "error": _bounded_text(str(error), limit=1200),
            }
        )
        open_proof_obligations = bool(open_obligation_ids(update))
        keep_tools_for_open_proof = (
            "record_state_no_progress" in str(error)
            and not bool(update.budget.get("settlement_mode"))
            and open_proof_obligations
        )
        claim_ready_obligations, claim_ready_opportunities = claim_ready_ids(
            update
        )
        submit_claims_needs_evidence = bool(
            (
                _is_missing_claim_contract_error(str(error))
                or _is_claim_binding_contract_error(str(error))
            )
            and (claim_ready_obligations or claim_ready_opportunities)
        )
        if submit_claims_needs_evidence:
            # The model intended to submit evidence it had already gathered but
            # omitted claim_submissions. A one-turn control-only repair gives it
            # the three typed control schemas instead of all target tools and
            # prevents another broad JSON generation from repeating the defect.
            update.budget["contract_repair_without_tools"] = True
            if not bool(update.budget.get("settlement_mode")):
                update.budget["claim_submit_repair_active"] = True
                update.budget["claim_submit_repair_obligation_ids"] = list(
                    claim_ready_obligations
                )[:8]
                update.budget["claim_submit_repair_opportunity_ids"] = list(
                    claim_ready_opportunities
                )[:8]
        if (
            "execute_tools requires at least one tool call" in str(error)
            or _is_missing_claim_contract_error(str(error))
            or "submit_claims_without_open_obligations" in str(error)
            or "terminal_obligation_cannot_be_resubmitted" in str(error)
            or "ready_obligation_action_stalled" in str(error)
            or "agent_action_stalled_no_progress" in str(error)
            or (
                "record_state_no_progress" in str(error)
                and not keep_tools_for_open_proof
            )
            or "record_state requires at least one coverage record" in str(error)
            or "record_state accepts coverage records only" in str(error)
        ):
            # Provider-side tool-selection occasionally degrades to an
            # execute_tools intent with no native call.  Generic JSON repair
            # keeps offering tools and can repeat that failure until the whole
            # session dies.  Force a JSON-only repair turn so typed coverage/claim
            # records can still be emitted from evidence already in state.
            if "execute_tools requires at least one tool call" in str(error):
                tool_retry = (
                    _non_negative_int(
                        update.budget.get("tool_action_contract_repair_attempts")
                    )
                    + 1
                )
                update.budget["tool_action_contract_repair_attempts"] = tool_retry
                # One failed native-tool attempt is enough to switch to the
                # JSON-only repair lane.  Waiting for a second identical failure
                # cost two extra 40K-token turns in R79 while the provider kept
                # returning execute_tools without a callable body.
                if tool_retry >= 1:
                    update.budget["contract_repair_without_tools"] = True
            elif not submit_claims_needs_evidence:
                update.budget["contract_repair_without_tools"] = True
        correction = _contract_repair_correction(
            str(error),
            settlement_mode=bool(update.budget.get("settlement_mode")),
            claim_submit_repair=bool(
                update.budget.get("claim_submit_repair_active")
            ),
        )
        if claim_repair_ids:
            correction = (
                "Do not resubmit the claim with the same evidence. Enter the bounded "
                "claim-repair lane, run the capability that produces the missing "
                "proof-lane evidence (for XSS: Chromium-observed target-side execution), "
                "read the resulting evidence, then submit only the affected claim."
            )
        if keep_tools_for_open_proof:
            correction = (
                "Open proof obligations remain. Do not repeat coverage records that "
                "are already in the ledger. Continue with execute_tools for the active "
                "hypotheses, or submit_claims from evidence you already inspected; use "
                "record_state only when it changes the live coverage frontier."
            )
        update.transcript.append(
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "kind": "host_target_contract_repair",
                        "attempt": consecutive,
                        "max_attempts": _MAX_MODEL_CONTRACT_REPAIRS,
                        "total_failures": failures,
                        "max_consecutive_failures": _MAX_MODEL_CONTRACT_REPAIRS,
                        "failure_signature": signature,
                        "error": _bounded_text(str(error), limit=500),
                        "correction": _bounded_text(correction, limit=500),
                        "required_response": (
                            "Return one valid JSON decision, or a valid provider "
                            "tool call. Use only the documented decision names and "
                            "typed state fields."
                        ),
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            }
        )
        return update

    def _human_gate_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        update = _copy_state_for_node(state)
        update.loop_condition = HUMAN_GATE
        self._remember(update)
        self._save_checkpoint(update, HUMAN_GATE)
        return update.model_dump(mode="json")

    def _grant_judge_evidence_tail(
        self,
        state: HostTargetLoopState,
        verdicts: tuple[Mapping[str, Any], ...],
        obligation_ids: tuple[str, ...],
    ) -> bool:
        """Reopen target proof once for a concrete Judge evidence gap.

        Settlement may freeze tools before the independent Judge has finished.
        A generic "needs evidence" response is not enough to reopen anything;
        the Judge must name the missing evidence/lane. The grant is global,
        time-bounded and call-bounded, and the same frozen state cannot request
        an unlimited sequence of proof tails.
        """

        if _non_negative_int(state.budget.get("judge_evidence_tail_segments")) >= 1:
            return False
        ids = set(obligation_ids)
        requirements: list[str] = []
        for verdict in verdicts:
            obligation_id = str(
                verdict.get("obligation_id")
                or verdict.get("obligation_ref")
                or ""
            ).strip()
            if obligation_id not in ids:
                continue
            for key in (
                "missing",
                "missing_evidence",
                "required_evidence",
                "repair_actions",
            ):
                value = verdict.get(key)
                values = value if isinstance(value, (list, tuple)) else [value]
                for item in values:
                    if item in (None, "", [], {}):
                        continue
                    text = (
                        json.dumps(item, ensure_ascii=False, sort_keys=True)
                        if isinstance(item, Mapping)
                        else str(item).strip()
                    )
                    if text and text not in requirements:
                        requirements.append(text)
        if not requirements:
            return False
        tail_turns = min(4, max(2, self.max_settlement_turns))
        state.budget["judge_evidence_tail_segments"] = 1
        state.budget["judge_evidence_tail_end_turn"] = state.turn_index + tail_turns
        state.budget["judge_evidence_tail_obligation_ids"] = list(obligation_ids)
        state.budget["judge_evidence_tail_requirements"] = requirements[:16]
        state.budget["proof_tail_used"] = True
        state.budget["proof_tail_turns"] = tail_turns
        state.budget["proof_tail_end_turn"] = state.turn_index + tail_turns
        state.budget["proof_tail_reentry_authorized"] = True
        state.budget["settlement_reentry_reason"] = "judge_evidence_tail"
        state.budget["effective_turn_limit"] = state.turn_index + tail_turns
        state.budget["settlement_mode"] = False
        state.budget["proof_budget_handoff_done"] = False
        state.budget.pop("settlement_model_partial_finish", None)
        state.budget.pop("settlement_auto_finish_reason", None)
        state.budget.pop("terminal_guard_finished_partial", None)
        state.budget.pop("terminal_guard_completion_safe", None)
        state.phase_label = str(
            state.budget.get("settlement_phase_before") or "validate"
        )
        state.budget["claim_repair_active"] = True
        state.budget["claim_repair_obligation_ids"] = list(obligation_ids)
        state.budget["claim_repair_tool_turns_remaining"] = tail_turns
        state.budget["claim_repair_tool_calls_remaining"] = 16
        state.transcript.append(
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "kind": "judge_evidence_tail",
                        "instruction": (
                            "Target tools are reopened for one bounded proof tail. "
                            "Produce the exact evidence gap named by the Judge, then "
                            "resubmit the same obligation. Do not repeat an action that "
                            "did not produce the missing evidence."
                        ),
                        "obligation_ids": list(obligation_ids),
                        "missing_evidence": requirements[:16],
                        "max_turns": tail_turns,
                        "max_tool_calls": 16,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            }
        )
        state.memory.append(
            {
                "kind": "judge_evidence_tail_granted",
                "obligation_ids": list(obligation_ids),
                "missing_evidence": requirements[:16],
                "turns": tail_turns,
                "turn_index": state.turn_index,
            }
        )
        return True

    def _verify_claims_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        self._remember(state)
        self.cancellation.raise_if_cancelled()
        submitted_claims = tuple(
            dict(claim)
            for claim in state.claim_submissions
            if isinstance(claim, Mapping)
            and str(
                claim.get("obligation_id")
                or claim.get("obligation_ref")
                or ""
            ).strip()
        )
        if not submitted_claims:
            update = _copy_state_for_node(state)
            update.claim_submissions = []
            update.loop_condition = ""
            update.memory.append(
                {
                    "kind": "claim_verify_skipped_empty_queue",
                    "reason": "no normalized claim reached the Judge boundary",
                    "turn_index": update.turn_index,
                }
            )
            self._remember(update)
            self._save_checkpoint(update, VERIFY_CLAIMS)
            return update.model_dump(mode="json")
        judge_output = self.verify_claims(
            submitted_claims,
            state,
        )
        judge_usage: Mapping[str, Any] = {}
        if isinstance(judge_output, Mapping) and (
            "verdicts" in judge_output or "rows" in judge_output
        ):
            raw_verdicts = judge_output.get("verdicts") or judge_output.get("rows") or ()
            raw_usage = judge_output.get("usage") or judge_output.get("model_usage")
            judge_usage = raw_usage if isinstance(raw_usage, Mapping) else {}
        elif isinstance(judge_output, Mapping):
            raw_verdicts = (judge_output,)
        else:
            raw_verdicts = judge_output or ()
        verdicts = tuple(
            dict(row)
            for row in raw_verdicts
            if isinstance(row, Mapping)
        )
        judged_on_return = {
            str(
                verdict.get("obligation_id")
                or verdict.get("obligation_ref")
                or ""
            ).strip()
            for verdict in verdicts
        }
        recovered_no_row_claims = tuple(
            claim
            for claim in submitted_claims
            if str(
                claim.get("obligation_id")
                or claim.get("obligation_ref")
                or ""
            ).strip()
            not in judged_on_return
        )
        if recovered_no_row_claims:
            # A missing Judge row is a contract gap, not evidence for either
            # side of the claim. Keep the Host alive and disposition every
            # uncovered claim as non-accepting needs_evidence so it can be
            # repaired or truthfully closed by the normal state machine.
            verdicts = (
                *verdicts,
                *(
                    {
                        "obligation_id": str(
                            claim.get("obligation_id")
                            or claim.get("obligation_ref")
                            or ""
                        ).strip(),
                        "status": "needs_evidence",
                        "reason": "judge_returned_no_verdict_row",
                        "decided_by": "host_contract_recovery",
                        "claim_goal": str(claim.get("claim_goal") or "prove"),
                    }
                    for claim in recovered_no_row_claims
                ),
            )
        submitted_claim_rows = {
            str(
                claim.get("obligation_id")
                or claim.get("obligation_ref")
                or ""
            ).strip(): dict(claim)
            for claim in submitted_claims
            if isinstance(claim, Mapping)
            and str(
                claim.get("obligation_id")
                or claim.get("obligation_ref")
                or ""
            ).strip()
        }
        enriched_verdicts: list[dict[str, Any]] = []
        for verdict in verdicts:
            enriched = dict(verdict)
            obligation_id = str(
                verdict.get("obligation_id")
                or verdict.get("obligation_ref")
                or ""
            ).strip()
            submitted = submitted_claim_rows.get(obligation_id)
            if submitted is not None:
                for key in (
                    "claim_id",
                    "claim",
                    "claim_goal",
                    "claim_kind",
                    "claim_class",
                    "class",
                    "target",
                    "method",
                    "parameter",
                    "auth_scope",
                    "report_fields",
                ):
                    if enriched.get(key) in (None, "", [], {}):
                        value = submitted.get(key)
                        if value not in (None, "", [], {}):
                            enriched[key] = (
                                dict(value) if isinstance(value, Mapping) else value
                            )
            enriched_verdicts.append(enriched)
        verdicts = tuple(enriched_verdicts)
        update = _copy_state_for_node(state)
        if recovered_no_row_claims:
            update.memory.append(
                {
                    "kind": "claim_judge_no_rows_recovered",
                    "obligation_ids": [
                        str(
                            claim.get("obligation_id")
                            or claim.get("obligation_ref")
                            or ""
                        ).strip()
                        for claim in recovered_no_row_claims
                    ],
                    "disposition": "needs_evidence",
                    "turn_index": update.turn_index,
                }
            )
        if judge_usage:
            update.model_usage = _merge_model_usage(
                update.model_usage,
                judge_usage,
            )
        update.judge_feedback.extend(verdicts)
        update.judge_feedback = update.judge_feedback[-48:]
        update.last_judge_feedback = list(verdicts)
        update.transcript.append(
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "kind": "judge_feedback",
                        "verdicts": _compact_verdicts(verdicts),
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            }
        )
        submitted_obligations = {
            str(
                claim.get("obligation_id")
                or claim.get("obligation_ref")
                or ""
            ).strip()
            for claim in update.claim_submissions
        }
        judged_obligations: set[str] = set()
        for verdict in verdicts:
            obligation_id = str(
                verdict.get("obligation_id")
                or verdict.get("obligation_ref")
                or ""
            ).strip()
            status = str(
                verdict.get("status") or verdict.get("verdict") or ""
            ).strip()
            if not obligation_id or status not in {
                "accepted",
                "refuted",
                "inconclusive",
                "not_attempted",
                "needs_evidence",
            }:
                raise ValueError("claim_judge_contract_invalid")
            if obligation_id not in update.obligations:
                raise ValueError(
                    f"claim_judge_unknown_obligation:{obligation_id}"
                )
            row = update.obligations[obligation_id]
            current_status = str(row.get("status") or "").strip().lower()
            if current_status in _TERMINAL_OBLIGATION_STATUSES:
                # A late Judge row can arrive after an obligation has already
                # reached a terminal status (for example not_attempted).  It
                # must be audit feedback, never a status regression back to
                # needs_evidence: reopening a terminal identity both violates
                # the persistence contract and discards the terminal history.
                # New evidence requires a revision obligation, not mutation of
                # the terminal one.
                update.memory.append(
                    {
                        "kind": "terminal_judge_status_ignored",
                        "obligation_id": obligation_id,
                        "terminal_status": current_status,
                        "incoming_status": status,
                    }
                )
                judged_obligations.add(obligation_id)
                continue
            source_hypothesis_id = str(
                row.get("source_hypothesis_id") or ""
            ).strip()
            terminal_alias_id = _terminal_source_verdict_alias(
                update,
                source_hypothesis_id,
                obligation_id=obligation_id,
                incoming_status=status,
            )
            if terminal_alias_id:
                # A Judge response may race a model-created alias of an
                # already terminal identity. It is audit evidence only; it
                # must never rewrite the source hypothesis or create a second
                # accepted/refuted identity.
                update.obligations[obligation_id] = {
                    **dict(row),
                    "status": "not_attempted",
                    "retry_open": False,
                    "duplicate_of": terminal_alias_id,
                    "decided_by": "terminal_identity_guard",
                    "reason": (
                        "Judge response belongs to a semantic alias of terminal "
                        f"identity {terminal_alias_id}; canonical verdict retained."
                    ),
                    "evidence_refs": list(
                        dict.fromkeys(
                            (
                                *_string_values(row.get("evidence_refs")),
                                *_string_values(
                                    verdict.get("evidence_refs")
                                    or verdict.get("evidence_ref")
                                ),
                            )
                        )
                    )[-24:],
                }
                update.memory.append(
                    {
                        "kind": "terminal_verdict_alias_ignored",
                        "obligation_id": obligation_id,
                        "canonical_obligation_id": terminal_alias_id,
                        "incoming_status": status,
                    }
                )
                judged_obligations.add(obligation_id)
                continue
            row["status"] = status
            row["evidence_refs"] = _string_values(
                verdict.get("evidence_refs")
                or verdict.get("evidence_ref")
            )
            row["missing"] = _string_values(verdict.get("missing"))
            row["reason"] = str(verdict.get("reason") or "")
            row["retry_open"] = status == "needs_evidence"
            row["judged_turn_index"] = update.turn_index
            if status == "accepted":
                row["evidence_turn_index"] = update.turn_index
            # Preserve the canonical evidence contract with the verdict. The
            # final ledger rebuilds records from the latest Host obligations,
            # so dropping evidence_shape here made an accepted live verdict
            # reappear as needs_evidence at report time.
            for key in (
                "claim_kind",
                "claim_goal",
                "claim_id",
                "evidence_shape",
                "evidence_shapes",
                "depth",
                "decided_by",
                "information_source",
                "sensitivity_basis",
                "self_review",
                "report_fields",
            ):
                if key not in verdict:
                    continue
                if key == "claim_kind" and obligation_id.startswith(
                    "obligation:objective:"
                ):
                    # Objective obligations are coverage containers.  A Judge
                    # verdict settles their status; it must not reclassify the
                    # object itself as a vulnerability finding.
                    continue
                value = verdict.get(key)
                if value not in (None, "", [], {}):
                    row[key] = (
                        dict(value)
                        if isinstance(value, Mapping)
                        else list(value)
                        if isinstance(value, (list, tuple))
                        else value
                    )
            row["claim_kind"] = _canonical_claim_kind(
                row.get("claim_kind"),
                default="",
            )
            _reconcile_terminal_hypothesis_status(
                update,
                row,
                status=status,
            )
            _apply_source_hypothesis_verdict(
                update,
                source_hypothesis_id,
                status=status,
            )
            _record_claim_revision_requirement(
                update,
                row,
                status=status,
                verdict=verdict,
            )
            judged_obligations.add(obligation_id)
        if (
            not submitted_obligations
            or "" in submitted_obligations
            or not submitted_obligations.issubset(judged_obligations)
        ):
            raise ValueError("claim_judge_did_not_cover_every_submission")
        needs_evidence_ids = tuple(
            obligation_id
            for obligation_id in submitted_obligations
            if str(
                (update.obligations.get(obligation_id) or {}).get("status")
                or ""
            ).strip()
            == "needs_evidence"
        )
        if needs_evidence_ids:
            judge_tail_consumed = (
                _non_negative_int(
                    update.budget.get("judge_evidence_tail_segments")
                )
                >= 1
            )
            if bool(update.budget.get("settlement_mode")) or judge_tail_consumed:
                reopened = self._grant_judge_evidence_tail(
                    update,
                    verdicts,
                    needs_evidence_ids,
                )
                if not reopened:
                    closed = _terminalize_unresolved_obligations(
                        update,
                        reason="proof_budget_exhausted_before_required_lane_evidence",
                        obligation_ids=needs_evidence_ids,
                    )
                    update.budget["claim_repair_active"] = False
                    update.budget["claim_repair_tool_turns_remaining"] = 0
                    update.budget["claim_repair_tool_calls_remaining"] = 0
                    update.budget.pop("claim_repair_obligation_ids", None)
                    update.memory.append(
                        {
                            "kind": "settlement_claim_repair_closed",
                            "obligation_ids": list(closed),
                            "reason": (
                                "Judge requested evidence after target tools were "
                                "frozen and the bounded evidence tail was unavailable"
                            ),
                            "turn_index": update.turn_index,
                        }
                    )
            else:
                update.budget["claim_repair_active"] = True
                update.budget["claim_repair_obligation_ids"] = list(needs_evidence_ids)
                update.budget["claim_repair_tool_turns_remaining"] = min(
                    4,
                    self.max_settlement_turns,
                )
                update.budget["claim_repair_tool_calls_remaining"] = 16
        else:
            update.budget["claim_repair_active"] = False
            update.budget.pop("claim_repair_obligation_ids", None)
            update.budget["claim_repair_tool_turns_remaining"] = 0
            update.budget["claim_repair_tool_calls_remaining"] = 0
            remaining_obligations, remaining_opportunities = claim_ready_ids(update)
            if not remaining_obligations and not remaining_opportunities:
                update.budget["claim_finalization_active"] = False
        update.claim_submissions = []
        update.loop_condition = ""
        # Verification is a checkpoint, not the end of proof.  A first accepted
        # claim must not put the whole target into settlement while the proof
        # budget and discovered coverage still justify more hypotheses.  The
        # dedicated proof-budget handoff below enters settlement exactly once.
        self._enter_settlement_after_proof_budget(update)
        _synchronize_coverage_guidance(update)
        objective_satisfied = bool(
            bool(update.objective_scope.get("benchmark_mode"))
            and objective_contract_outcome(update).get("satisfied")
        )
        if (
            (bool(update.budget.get("settlement_mode")) or objective_satisfied)
            and settlement_ready_for_finish(update)
        ):
            update.loop_condition = FINISH
            update.budget["settlement_auto_finish_reason"] = (
                "objective_contract_satisfied"
                if objective_satisfied
                else "judge_verdict_closed_canonical_frontier"
            )
            update.memory.append(
                {
                    "kind": "settlement_auto_finish",
                    "reason": (
                        "objective_contract_satisfied"
                        if objective_satisfied
                        else "all_obligations_and_coverage_frontiers_terminal"
                    ),
                    "turn_index": update.turn_index,
                }
            )
        self._remember(update)
        self.cancellation.raise_if_cancelled()
        self._save_checkpoint(update, VERIFY_CLAIMS)
        return update.model_dump(mode="json")

    def _finish_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        update = _copy_state_for_node(state)
        _synchronize_target_graph(update)
        if bool(update.objective_scope.get("benchmark_mode")):
            objective_outcome = objective_contract_outcome(update)
            if not bool(objective_outcome.get("satisfied")):
                raise HostPreflightError(
                    "benchmark_objective_not_satisfied:"
                    + str(objective_outcome.get("status") or "open")
                )
        preflight = build_host_preflight_report(update)
        update.budget["preflight"] = preflight.model_dump(mode="json")
        if not preflight.passed:
            failures = ", ".join(
                issue.code for issue in preflight.issues if issue.severity == "error"
            )
            raise HostPreflightError(
                f"host_finish_preflight_failed: {failures or 'unknown invariant failure'}"
            )
        completion = settlement_reading(update)
        update.terminal_status = "finished"
        update.loop_condition = ""
        existing_disposition = str(
            update.budget.get("coverage_disposition") or ""
        )
        if bool(completion.get("objective_satisfied")):
            update.budget["completion_mode"] = "objective_achieved"
            update.budget["coverage_disposition"] = (
                "objective_achieved"
                if completion["complete"]
                else "objective_achieved_with_residual_coverage"
            )
            update.budget["terminal_reason"] = "objective_contract_satisfied"
        elif completion["complete"]:
            update.budget["completion_mode"] = "coverage_complete"
        elif (
            completion["safe_to_finish"]
            and int(completion.get("explicit_deferral_debt_count") or 0) > 0
        ):
            update.budget["completion_mode"] = "finished_with_explicit_deferral"
        elif bool(update.budget.get("settlement_model_partial_finish")):
            update.budget["completion_mode"] = "truthful_partial_finish"
        elif bool(update.budget.get("settlement_contract_repair_partial_finish")):
            update.budget["completion_mode"] = "contract_repair_partial_finish"
        else:
            update.budget["completion_mode"] = "deferred_low_value_coverage"
        if bool(completion.get("objective_satisfied")):
            pass
        elif completion["complete"]:
            if not existing_disposition or existing_disposition.startswith("partial_"):
                update.budget["coverage_disposition"] = "complete"
        elif (
            completion["safe_to_finish"]
            and int(completion.get("explicit_deferral_debt_count") or 0) > 0
        ):
            update.budget["coverage_disposition"] = (
                "finished_with_explicit_deferral"
            )
        elif not existing_disposition.startswith("partial_"):
            update.budget["coverage_disposition"] = (
                "partial_after_deferred_coverage"
            )
        update.budget["completion_blocking_debt_count"] = completion[
            "blocking_debt_count"
        ]
        update.budget["completion_deferred_debt_count"] = completion[
            "deferrable_debt_count"
        ]
        update.budget["completion_explicit_deferral_debt_count"] = int(
            completion.get("explicit_deferral_debt_count") or 0
        )
        update.budget["completion_explicit_deferrals"] = list(
            completion.get("explicit_deferrals") or ()
        )[:64]
        update.budget.pop("exhausted_reason", None)
        update.budget.pop("terminal_reason", None)
        if update.budget.get("completion_mode") == "objective_achieved":
            update.budget["terminal_reason"] = "objective_contract_satisfied"
        elif update.budget.get("completion_mode") == "finished_with_explicit_deferral":
            update.budget["terminal_reason"] = "explicit_coverage_deferral"
        # The checkpoint is the first durable terminal decision consumed by the
        # worker completion callback. Apply the independent consistency guard
        # before saving it so a truthful partial finish cannot be checkpointed as
        # ``finished`` and later require an illegal terminal downgrade.
        update = _enforce_finished_state_consistency(update)
        self._remember(update)
        self._save_checkpoint(update, FINISH)
        return update.model_dump(mode="json")

    def _budget_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        update = _copy_state_for_node(state)
        _synchronize_target_graph(update)
        update.loop_condition = ""
        if bool(update.budget.get("settlement_mode")):
            (
                ready_obligations_before_close,
                ready_opportunities_before_close,
            ) = claim_ready_ids(update)
            # A consumed closure budget must not turn accepted findings into a
            # failed mission.  Any unresolved obligation is closed as an explicit
            # non-finding disposition, while every Judge-owned terminal verdict
            # remains untouched.
            newly_unresolved_obligation_ids = _terminalize_unresolved_obligations(
                update,
                reason="proof_budget_exhausted",
            )
            unresolved_obligation_ids = list(
                dict.fromkeys(
                    (
                        *(
                            str(item)
                            for item in update.budget.get(
                                "settlement_unresolved_obligation_ids", ()
                            )
                            if str(item)
                        ),
                        *newly_unresolved_obligation_ids,
                    )
                )
            )
            remaining_coverage_gap_count = _remaining_coverage_gap_count(update)
            unresolved_coverage = unresolved_coverage_requirements(update)
            unreviewed_units = unreviewed_applicability_units(update)
            unvisited_endpoints = unvisited_surface_endpoints(update)
            completion = settlement_reading(update)
            blocked = bool(completion["blocking_debt_count"])
            target_unreachable = bool(update.budget.get("target_unreachable"))
            hard_budget_stop_reason = self._budget_stop_reason(update)
            truthful_settlement_partial = bool(
                blocked
                and not target_unreachable
                and not hard_budget_stop_reason
            )
            update.terminal_status = (
                "budget_exhausted"
                if blocked and not truthful_settlement_partial
                else "finished"
            )
            # This is a derived reading, not a historical preference.  A stale
            # partial disposition from an earlier projection must not survive a
            # settlement turn whose canonical frontier is now clean.
            if blocked:
                # Preserve the more specific partial cause already recorded by
                # contract repair or the terminal guard.  Only a clean frontier
                # is allowed to replace a stale partial reading.
                if not str(
                    update.budget.get("coverage_disposition") or ""
                ).startswith("partial_"):
                    update.budget["coverage_disposition"] = (
                        "partial_after_settlement_budget"
                    )
            elif completion["complete"]:
                update.budget["coverage_disposition"] = (
                    "complete_after_settlement_budget"
                )
                update.budget["completion_mode"] = "coverage_complete"
            elif int(completion.get("explicit_deferral_debt_count") or 0) > 0:
                update.budget["coverage_disposition"] = (
                    "finished_with_explicit_deferral"
                )
                update.budget["completion_mode"] = (
                    "finished_with_explicit_deferral"
                )
                update.budget["terminal_reason"] = "explicit_coverage_deferral"
            else:
                update.budget["coverage_disposition"] = (
                    "partial_after_deferred_coverage"
                )
                update.budget["completion_mode"] = "deferred_low_value_coverage"
            update.budget["settlement_unresolved_obligation_ids"] = list(
                unresolved_obligation_ids
            )
            update.budget["completion_blocking_debt_count"] = completion[
                "blocking_debt_count"
            ]
            update.budget["completion_deferred_debt_count"] = completion[
                "deferrable_debt_count"
            ]
            update.budget["completion_explicit_deferral_debt_count"] = int(
                completion.get("explicit_deferral_debt_count") or 0
            )
            update.budget["completion_explicit_deferrals"] = list(
                completion.get("explicit_deferrals") or ()
            )[:64]
            if blocked and not truthful_settlement_partial:
                update.budget["exhausted_reason"] = (
                    "target_unreachable"
                    if bool(update.budget.get("target_unreachable"))
                    else hard_budget_stop_reason
                    or "settlement_coverage_incomplete"
                )
                update.budget["terminal_reason"] = update.budget["exhausted_reason"]
                update.budget["settlement_unresolved_coverage_gap_count"] = (
                    remaining_coverage_gap_count
                )
                update.budget["settlement_unresolved_coverage_requirements"] = list(
                    unresolved_coverage
                )
                update.budget["settlement_unreviewed_units"] = list(
                    unreviewed_units
                )
                update.budget["settlement_unvisited_endpoints"] = list(
                    unvisited_endpoints
                )
            elif truthful_settlement_partial:
                # The Agent used its complete settlement window without leaving
                # a runtime budget stop. Claim-ready items that were not submitted
                # remain explicit residual work; they are not discarded and do
                # not turn a frozen-tool coverage close into a token/provider
                # failure. This distinction is the R184 root cause.
                update.budget["settlement_model_partial_finish"] = True
                update.budget["completion_mode"] = "truthful_partial_finish"
                update.budget["coverage_disposition"] = (
                    "partial_after_settlement_budget"
                )
                update.budget["terminal_reason"] = (
                    "settlement_budget_elapsed_truthful_partial"
                )
                update.budget["settlement_unresolved_coverage_gap_count"] = (
                    remaining_coverage_gap_count
                )
                update.budget["settlement_unresolved_coverage_requirements"] = list(
                    unresolved_coverage
                )
                update.budget["settlement_unreviewed_units"] = list(
                    unreviewed_units
                )
                update.budget["settlement_unvisited_endpoints"] = list(
                    unvisited_endpoints
                )
                update.budget[
                    "settlement_unsubmitted_claim_ready_obligation_ids"
                ] = list(ready_obligations_before_close)
                update.budget[
                    "settlement_unsubmitted_claim_ready_opportunity_ids"
                ] = list(ready_opportunities_before_close)
                update.budget.pop("exhausted_reason", None)
            else:
                update.budget.pop("exhausted_reason", None)
                update.budget.pop("terminal_reason", None)
                if (
                    update.budget.get("completion_mode")
                    == "finished_with_explicit_deferral"
                ):
                    update.budget["terminal_reason"] = (
                        "explicit_coverage_deferral"
                    )
                if hard_budget_stop_reason:
                    update.budget["settlement_hard_budget_stop_reason"] = (
                        hard_budget_stop_reason
                    )
        else:
            update.terminal_status = "budget_exhausted"
            if not str(update.budget.get("exhausted_reason") or "").strip():
                update.budget["exhausted_reason"] = (
                    self._budget_stop_reason(update) or "max_turns_exhausted"
                )
            update.budget["terminal_reason"] = update.budget["exhausted_reason"]
        self._remember(update)
        self._save_checkpoint(update, "budget_exhausted")
        return update.model_dump(mode="json")

    def _contract_repair_exhausted_node(
        self,
        state: HostTargetLoopState,
    ) -> dict[str, Any]:
        """Finalize a model-contract stop without mislabelling it as a budget stop."""

        update = _copy_state_for_node(state)
        _synchronize_target_graph(update)
        update.loop_condition = ""
        update.terminal_status = "contract_repair_exhausted"
        update.budget["terminal_reason"] = str(
            update.budget.get("exhausted_reason")
            or update.budget.get("terminal_reason")
            or "contract_repair_exhausted"
        )
        self._remember(update)
        self._save_checkpoint(update, "contract_repair_exhausted")
        return update.model_dump(mode="json")

    def _cancelled_node(self, state: HostTargetLoopState) -> dict[str, Any]:
        update = _copy_state_for_node(state)
        update.terminal_status = "cancelled"
        update.loop_condition = ""
        return update.model_dump(mode="json")

    def _route_from_initialize(self, state: HostTargetLoopState) -> str:
        if state.loop_condition == VERIFY_CLAIMS:
            return VERIFY_CLAIMS
        if _grant_claim_finalization_tail(state):
            return AGENT_TURN
        if self._budget_stop_reason(state):
            return "budget_exhausted"
        if state.turn_index >= self._effective_turn_limit(state) and not state.loop_condition:
            return "budget_exhausted"
        return AGENT_TURN

    def _route_from_agent_turn(self, state: HostTargetLoopState) -> str:
        if (
            self.maintenance_callback is not None
            and state.turn_index > 0
            and state.turn_index % 10 == 0
        ):
            self.maintenance_callback(state)
        if state.terminal_status == "contract_repair_exhausted":
            return "contract_repair_exhausted"
        if state.terminal_status == "budget_exhausted":
            return "budget_exhausted"
        if state.loop_condition == FINISH:
            return FINISH
        if (
            state.loop_condition == "execute_tools"
            and _claim_finalization_deadline_blocks_tools(
                state,
                effective_turn_limit=self._effective_turn_limit(state),
            )
        ):
            return AGENT_TURN
        if self._budget_stop_reason(state):
            return "budget_exhausted"
        handoff_reason = self._budget_handoff_reason(state)
        if handoff_reason and not bool(state.budget.get("settlement_mode")):
            # A tool decision made at the reserve boundary must not start one
            # more tool batch.  Convert it into a settlement prompt instead.
            self._enter_settlement_after_proof_budget(
                state,
                force=True,
                reason=handoff_reason,
            )
            return AGENT_TURN
        if state.loop_condition == "execute_tools" and _mandatory_proof_deadline_blocks_turn(
            state
        ):
            return AGENT_TURN
        if state.loop_condition == "execute_tools":
            return TOOL_ACTIONS
        if state.loop_condition == HUMAN_GATE:
            return HUMAN_GATE
        if state.loop_condition == VERIFY_CLAIMS:
            return VERIFY_CLAIMS
        if state.turn_index >= self._effective_turn_limit(state):
            return "budget_exhausted"
        if not state.loop_condition:
            return AGENT_TURN
        raise ValueError(
            f"Host target loop has no route for condition {state.loop_condition!r}"
        )

    def _route_to_next_turn(self, state: HostTargetLoopState) -> str:
        if state.terminal_status == "contract_repair_exhausted":
            return "contract_repair_exhausted"
        if state.terminal_status == "budget_exhausted":
            return "budget_exhausted"
        if state.loop_condition == FINISH:
            return FINISH
        if _grant_claim_finalization_tail(state):
            return AGENT_TURN
        handoff_reason = self._budget_handoff_reason(state)
        if handoff_reason and not bool(state.budget.get("settlement_mode")):
            self._enter_settlement_after_proof_budget(
                state,
                force=True,
                reason=handoff_reason,
            )
            if self._budget_stop_reason(state):
                return "budget_exhausted"
            return AGENT_TURN
        if self._budget_stop_reason(state):
            return "budget_exhausted"
        if state.loop_condition == "waiting_subagent":
            return "waiting_subagent"
        if state.turn_index >= self._effective_turn_limit(state) and not state.loop_condition:
            return "budget_exhausted"
        return AGENT_TURN

    def _enter_settlement_after_proof_budget(
        self,
        state: HostTargetLoopState,
        *,
        force: bool = False,
        reason: str = "",
    ) -> None:
        proof_limit = _non_negative_int(state.budget.get("max_turns"))
        proof_tail_turns = _non_negative_int(state.budget.get("proof_tail_turns"))
        proof_tail_end = _non_negative_int(state.budget.get("proof_tail_end_turn"))
        proof_tail_segments = _non_negative_int(
            state.budget.get("proof_tail_segments")
        )
        in_granted_tail = (
            bool(state.budget.get("proof_tail_used"))
            and proof_tail_turns > 0
            and _non_negative_int(state.turn_index) < proof_tail_end
        )
        safety_handoff = force and reason not in {
            "",
            "proof_turn_budget_exhausted",
        }
        if in_granted_tail and not safety_handoff:
            return
        last_evidence_turn = max(
            _latest_accepted_evidence_turn(state),
            _latest_typed_evidence_turn(state),
        )
        current_settlement = settlement_reading(state)
        current_debt_count = _non_negative_int(current_settlement.get("debt_count"))
        current_blocking_debt_count = _non_negative_int(
            current_settlement.get("blocking_debt_count")
        )
        # Surface observations and recon obligations are accepted too. They
        # prove that a page exists, not that the proof tail converted a
        # mechanism into a confirmed finding. Use the canonical finding count so
        # ordinary GET responses cannot keep extending proof work.
        current_accepted_count = _non_negative_int(
            current_settlement.get("accepted_finding_count")
        )
        remaining_work = bool(
            current_debt_count
            or open_obligation_ids(state)
            or unvisited_surface_endpoints(state, limit=1)
        )
        frontier = exploration_frontier(state)
        mandatory_closure_surfaces = list(
            frontier.get("mandatory_closure_surfaces") or ()
        )
        high_value_proof_surfaces = list(
            frontier.get("high_value_proof_surfaces") or ()
        )
        if (
            not safety_handoff
            and not in_granted_tail
            and proof_tail_segments < _MAX_PROOF_TAIL_SEGMENTS
            and proof_limit > 0
            and _non_negative_int(state.turn_index) >= proof_limit
            and current_blocking_debt_count
            and mandatory_closure_surfaces
        ):
            tail_turns = _proof_tail_turn_allowance(
                mandatory_closure_surfaces,
                high_value_proof_surfaces,
                unvisited_surface_endpoints(state),
            )
            # Settlement is for organizing existing evidence, not for proving
            # a state-changing mechanism. If the proof boundary arrives while
            # mandatory closure surfaces are still live, give exactly one
            # bounded target-tool continuation. The existing no-progress guard
            # prevents this from becoming a second unlimited proof loop.
            state.budget["proof_tail_used"] = True
            state.budget["proof_tail_turns"] = tail_turns
            state.budget["proof_tail_segments"] = _MAX_PROOF_TAIL_SEGMENTS
            state.budget["proof_tail_granted_turn"] = state.turn_index
            state.budget["proof_tail_baseline_evidence_turn"] = last_evidence_turn
            state.budget["proof_tail_baseline_debt_count"] = current_debt_count
            state.budget["proof_tail_baseline_blocking_debt_count"] = (
                current_blocking_debt_count
            )
            state.budget["proof_tail_baseline_accepted_count"] = current_accepted_count
            state.budget["proof_tail_end_turn"] = state.turn_index + tail_turns
            state.budget["effective_turn_limit"] = state.budget["proof_tail_end_turn"]
            state.budget["proof_tail_reason"] = (
                "mandatory_closure_surfaces_before_settlement"
            )
            state.memory.append(
                {
                    "kind": "proof_tail_granted",
                    "turns": tail_turns,
                    "reason": (
                        "mandatory state-changing mechanisms require proof or a "
                        "target-bound terminal disposition"
                    ),
                    "turn_index": state.turn_index,
                }
            )
            return
        if (
            not safety_handoff
            and not in_granted_tail
            and proof_tail_segments < _MAX_PROOF_TAIL_SEGMENTS
            and proof_limit > 0
            and _non_negative_int(state.turn_index) >= proof_limit
            and current_blocking_debt_count
            and high_value_proof_surfaces
        ):
            tail_turns = _proof_tail_turn_allowance(
                mandatory_closure_surfaces,
                high_value_proof_surfaces,
                unvisited_surface_endpoints(state),
            )
            state.budget["proof_tail_used"] = True
            state.budget["proof_tail_turns"] = tail_turns
            state.budget["proof_tail_segments"] = _MAX_PROOF_TAIL_SEGMENTS
            state.budget["proof_tail_granted_turn"] = state.turn_index
            state.budget["proof_tail_baseline_evidence_turn"] = last_evidence_turn
            state.budget["proof_tail_baseline_debt_count"] = current_debt_count
            state.budget["proof_tail_baseline_blocking_debt_count"] = (
                current_blocking_debt_count
            )
            state.budget["proof_tail_baseline_accepted_count"] = current_accepted_count
            state.budget["proof_tail_end_turn"] = state.turn_index + tail_turns
            state.budget["effective_turn_limit"] = state.budget["proof_tail_end_turn"]
            state.budget["proof_tail_reason"] = (
                "high_value_proof_lane_before_settlement"
            )
            state.memory.append(
                {
                    "kind": "proof_tail_granted",
                    "turns": tail_turns,
                    "reason": (
                        "client-execution or bounded-credential surfaces require "
                        "their registered proof lane before settlement"
                    ),
                    "surfaces": high_value_proof_surfaces[:12],
                    "turn_index": state.turn_index,
                }
            )
            return
        if (
            not safety_handoff
            and not in_granted_tail
            and proof_tail_segments < _MAX_PROOF_TAIL_SEGMENTS
            and proof_limit > 0
            and _non_negative_int(state.turn_index) >= proof_limit
            and unvisited_surface_endpoints(state, limit=1)
        ):
            tail_turns = _proof_tail_turn_allowance(
                unvisited_surface_endpoints(state)
            )
            # A comprehensive target session must not enter settlement merely
            # because its proof-turn counter hit the limit while already
            # discovered same-origin endpoints are still unvisited. R93 reached
            # turn 96 with weak_id, xss_d and xss_s undiscovered by the Host
            # session; settlement then froze tools and made those findings
            # impossible. Grant one bounded breadth tail to visit/ disposition
            # the remaining surface.
            state.budget["proof_tail_used"] = True
            state.budget["proof_tail_turns"] = tail_turns
            state.budget["proof_tail_segments"] = _MAX_PROOF_TAIL_SEGMENTS
            state.budget["proof_tail_granted_turn"] = state.turn_index
            state.budget["proof_tail_baseline_evidence_turn"] = last_evidence_turn
            state.budget["proof_tail_baseline_debt_count"] = current_debt_count
            state.budget["proof_tail_baseline_blocking_debt_count"] = (
                current_blocking_debt_count
            )
            state.budget["proof_tail_baseline_accepted_count"] = current_accepted_count
            state.budget["proof_tail_end_turn"] = state.turn_index + tail_turns
            state.budget["effective_turn_limit"] = state.budget["proof_tail_end_turn"]
            state.budget["proof_tail_reason"] = "unvisited_surface_frontier_before_settlement"
            state.memory.append(
                {
                    "kind": "proof_tail_granted",
                    "turns": tail_turns,
                    "reason": "remaining discovered endpoints require final breadth review",
                    "turn_index": state.turn_index,
                }
            )
            return
        if (
            not safety_handoff
            and not in_granted_tail
            and proof_tail_segments < _MAX_PROOF_TAIL_SEGMENTS
            and proof_limit > 0
            and _non_negative_int(state.turn_index) >= proof_limit
            and remaining_work
            and last_evidence_turn > 0
            and last_evidence_turn
            >= max(0, proof_limit - min(4, self.max_settlement_turns))
        ):
            tail_turns = min(
                _PROOF_TAIL_TURNS,
                max(3, self.max_settlement_turns * 2),
            )
            state.budget["proof_tail_used"] = True
            state.budget["proof_tail_turns"] = tail_turns
            state.budget["proof_tail_segments"] = _MAX_PROOF_TAIL_SEGMENTS
            state.budget["proof_tail_granted_turn"] = state.turn_index
            state.budget["proof_tail_baseline_evidence_turn"] = last_evidence_turn
            state.budget["proof_tail_baseline_debt_count"] = current_debt_count
            state.budget["proof_tail_baseline_blocking_debt_count"] = (
                current_blocking_debt_count
            )
            state.budget["proof_tail_baseline_accepted_count"] = current_accepted_count
            state.budget["proof_tail_end_turn"] = state.turn_index + tail_turns
            state.budget["effective_turn_limit"] = state.budget["proof_tail_end_turn"]
            state.budget["proof_tail_reason"] = "recent_evidence_before_settlement"
            state.memory.append(
                {
                    "kind": "proof_tail_granted",
                    "turns": tail_turns,
                    "reason": "accepted evidence opened work that must close before settlement",
                    "turn_index": state.turn_index,
                }
            )
            return
        if (
            (not force and not proof_limit)
            or (not force and _non_negative_int(state.turn_index) < proof_limit)
            or self.max_settlement_turns <= 0
        ):
            return
        if not bool(state.budget.get("settlement_mode")):
            state.budget["settlement_mode"] = True
            state.budget["max_settlement_turns"] = self.max_settlement_turns
            # Proof and settlement have separate failure domains. A valid
            # proof decision already cleared its repairs; however the final
            # proof turn can legitimately fail and trigger handoff. Carrying
            # that streak into settlement made the first malformed closure
            # response inherit a nearly exhausted proof repair allowance.
            state.budget.pop("consecutive_model_contract_failures", None)
            state.budget.pop("model_contract_failure_signature", None)
            state.budget.pop("contract_repair_ledger_fingerprint", None)
            state.budget.pop(
                "contract_repair_cycles_without_ledger_progress",
                None,
            )
            state.budget["settlement_phase_before"] = state.phase_label or "verify"
            state.budget["settlement_basis_per_run_token_budget"] = (
                _non_negative_int(state.budget.get("per_run_token_budget"))
            )
            state.budget["settlement_basis_max_turns"] = proof_limit
            state.budget["settlement_basis_engagement_uncached_remaining"] = (
                _non_negative_int(
                    state.budget.get("engagement_uncached_remaining")
                    or state.budget.get("claim_uncached_remaining")
                )
            )
            state.budget["settlement_token_reserve"] = max(
                _settlement_budget_reserve(
                    _non_negative_int(state.budget.get("per_run_token_budget")),
                    self.max_settlement_turns,
                ),
                _settlement_budget_reserve(
                    _non_negative_int(
                        state.budget.get("engagement_uncached_remaining")
                        or state.budget.get("claim_uncached_remaining")
                    ),
                    self.max_settlement_turns,
                ),
            )
        if bool(state.budget.get("proof_budget_handoff_done")):
            return
        state.budget["proof_budget_handoff_turn"] = max(
            proof_limit,
            _non_negative_int(state.turn_index),
        )
        state.budget["effective_turn_limit"] = (
            state.budget["proof_budget_handoff_turn"]
            + self.max_settlement_turns
        )
        state.budget["proof_budget_handoff_reason"] = (
            reason or "proof_turn_budget_exhausted"
        )
        if reason == "target_unreachable":
            # No target bytes can arrive. Keep one final model turn to submit
            # already-proven claims or finish truthfully, then close the session
            # as target-unreachable. Additional settlement calls cannot create
            # new target evidence and only delay the external failure.
            state.budget["settlement_model_call_limit"] = 1
        # Proof and closure are different jobs, but settlement is not a new
        # provider conversation. Replacing the transcript here destroyed the
        # reusable cache prefix on every proof-to-close transition (R177 lost
        # 338 messages and cache fell to 81.27%). Keep history append-only and
        # make the settlement contract the newest instruction.
        previous_messages = len(state.transcript)
        state.transcript = [
            *state.transcript,
            {
                "role": "user",
                "content": json.dumps(
                    redact_secrets({
                        "kind": "settlement_handoff",
                        "reason": reason or "proof_turn_budget_exhausted",
                        "instruction": (
                            "Target tools are closed and unavailable. Do not return "
                            "decision=execute_tools. Submit Judge-ready claims from the "
                            "already recorded evidence, or finish with every unresolved "
                            "mechanism and endpoint preserved as truthful partial debt. "
                            "record_state is limited to applicability_records and "
                            "surface_review_records for already observed facts; it may "
                            "not add target tools, hypotheses, claims or new target facts."
                        ),
                        "allowed_decisions": [
                            "submit_claims",
                            "record_state",
                            "finish",
                        ],
                        "prior_transcript_messages": previous_messages,
                    }),
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            }
        ]
        state.phase_label = "close"
        state.budget["proof_budget_handoff_done"] = True
        _record_context_metric(
            state,
            {
                "kind": "settlement_transcript_handoff",
                "prior_transcript_messages": previous_messages,
                "remaining_transcript_messages": len(state.transcript),
                "history_mode": "append_only",
            }
        )
        state.pending_tool_calls = []

    def _effective_turn_limit(self, state: HostTargetLoopState) -> int:
        if bool(state.budget.get("settlement_mode")):
            proof_limit = _non_negative_int(
                state.budget.get("proof_budget_handoff_turn")
            ) or self.max_turns
            return proof_limit + self.max_settlement_turns
        return max(
            self.max_turns + _non_negative_int(state.budget.get("proof_tail_turns")),
            _non_negative_int(state.budget.get("proof_tail_end_turn")),
        )

    def _budget_handoff_reason(self, state: HostTargetLoopState) -> str:
        """Return when proof work must stop, leaving room for settlement."""

        if bool(state.budget.get("settlement_mode")):
            return ""
        budget = state.budget
        token_limit = _non_negative_int(budget.get("per_run_token_budget"))
        tokens_used = _non_negative_int(state.model_usage.get("prompt_tokens")) + (
            _non_negative_int(state.model_usage.get("completion_tokens"))
        )
        if token_limit:
            reserve = _settlement_budget_reserve(
                token_limit,
                self.max_settlement_turns,
            )
            if tokens_used >= max(0, token_limit - reserve):
                return "token_budget_reserve"
        remaining_key = next(
            (
                key
                for key in ("claim_uncached_remaining", "engagement_uncached_remaining")
                if key in budget
            ),
            "",
        )
        if remaining_key:
            remaining = _non_negative_int(budget.get(remaining_key))
            reserve = _settlement_budget_reserve(
                remaining,
                self.max_settlement_turns,
            )
            baseline = _non_negative_int(budget.get("claim_uncached_baseline"))
            uncached_used = _non_negative_int(
                state.model_usage.get("uncached_prompt_tokens")
            ) + _non_negative_int(state.model_usage.get("completion_tokens"))
            if uncached_used - baseline >= max(0, remaining - reserve):
                return "engagement_uncached_budget_reserve"
        return ""

    def _budget_stop_reason(self, state: HostTargetLoopState) -> str:
        budget = state.budget
        tool_limit = _non_negative_int(budget.get("max_tool_calls"))
        tools_used = _non_negative_int(budget.get("tool_calls_used"))
        if tool_limit and tools_used >= tool_limit:
            return "tool_call_budget_exhausted"
        token_limit = _non_negative_int(budget.get("per_run_token_budget"))
        tokens_used = _non_negative_int(state.model_usage.get("prompt_tokens")) + (
            _non_negative_int(state.model_usage.get("completion_tokens"))
        )
        if token_limit and tokens_used >= token_limit:
            return "token_budget_exhausted"
        # The worker envelope names the engagement allowance
        # ``engagement_uncached_remaining``; older checkpoints used a
        # claim-scoped alias.  Both are hard stop signals.  Missing the former
        # let r45 keep calling the model after its token allowance was zero and
        # end in a contract-repair loop instead of stopping honestly.
        remaining_key = next(
            (
                key
                for key in (
                    "claim_uncached_remaining",
                    "engagement_uncached_remaining",
                )
                if key in budget
            ),
            "",
        )
        if remaining_key:
            engagement_remaining = _non_negative_int(
                budget.get(remaining_key)
            )
            baseline = _non_negative_int(budget.get("claim_uncached_baseline"))
            uncached_used = _non_negative_int(
                state.model_usage.get("uncached_prompt_tokens")
            ) + _non_negative_int(state.model_usage.get("completion_tokens"))
            if uncached_used - baseline >= engagement_remaining:
                return "engagement_uncached_budget_exhausted"
        return ""

    def _remember(self, state: HostTargetLoopState) -> None:
        self._last_state = _copy_state_for_node(state)

    def _terminal_result(
        self,
        state: HostTargetLoopState,
    ) -> HostTargetLoopResult | None:
        if state.terminal_status == "finished":
            return HostTargetLoopResult(status="finished", state=state)
        if state.terminal_status == "cancelled":
            return HostTargetLoopResult(
                status="cancelled",
                state=state,
                reason="execution_cancelled",
            )
        if state.terminal_status == "budget_exhausted":
            return HostTargetLoopResult(
                status="budget_exhausted",
                state=state,
                reason=str(
                    "target_unreachable"
                    if state.budget.get("target_unreachable")
                    else state.budget.get("exhausted_reason")
                    or "max_turns_exhausted"
                ),
            )
        if state.terminal_status == "contract_repair_exhausted":
            return HostTargetLoopResult(
                status="contract_repair_exhausted",
                state=state,
                reason=str(
                    state.budget.get("terminal_reason")
                    or state.budget.get("exhausted_reason")
                    or "contract_repair_exhausted"
                ),
            )
        if state.terminal_status == "failed":
            return HostTargetLoopResult(
                status="failed",
                state=state,
                reason=str(
                    state.budget.get("failure_reason")
                    or "host_target_loop_failed"
                ),
            )
        if state.loop_condition == "waiting_subagent":
            return HostTargetLoopResult(
                status="waiting_subagent",
                state=state,
                reason="subagent_wait",
            )
        if state.loop_condition == HUMAN_GATE and state.pending_gate:
            return HostTargetLoopResult(
                status="waiting_gate",
                state=state,
                reason="human_gate_pending",
            )
        return None

    def _save_checkpoint(self, state: HostTargetLoopState, node_id: str) -> None:
        _bind_target_session_identity(state)
        if self.checkpoint is None:
            return
        self.checkpoint(_copy_state_for_node(state), node_id)

    def _cancelled_result(
        self,
        state: HostTargetLoopState,
        exc: ExecutionCancelledError,
    ) -> HostTargetLoopResult:
        state.terminal_status = "cancelled"
        state.loop_condition = ""
        try:
            self._save_checkpoint(state, "cancelled")
            if self._checkpointer is not None:
                self.graph.update_state(
                    {"configurable": {"thread_id": state.host_run_id}},
                    state.model_dump(mode="json"),
                    as_node="cancelled",
                )
        except Exception as checkpoint_exc:  # noqa: BLE001
            return HostTargetLoopResult(
                status="failed",
                state=state,
                reason=(
                    f"cancellation_checkpoint_failed:"
                    f"{type(checkpoint_exc).__name__}:{checkpoint_exc}"
                ),
            )
        return HostTargetLoopResult(
            status="cancelled",
            state=state,
            reason=str(exc) or "execution_cancelled",
        )


def _string_values(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        values = (value,)
    elif isinstance(value, Mapping):
        values = tuple(value.values())
    elif isinstance(value, Iterable):
        values = tuple(value)
    else:
        values = (value,)
    return [str(item).strip() for item in values if str(item).strip()]


_REUSE_METADATA_ARGUMENTS = frozenset({"asset_id", "evidence_goal", "reason"})


def canonical_tool_reuse_arguments(arguments: Any) -> dict[str, Any]:
    """Remove narration fields that do not change a read-only call's identity."""

    if not isinstance(arguments, Mapping):
        return {}
    return {
        str(key): value
        for key, value in arguments.items()
        if str(key) not in _REUSE_METADATA_ARGUMENTS
    }


def host_tool_reuse_key(tool_id: str, arguments: Any) -> str:
    payload = json.dumps(
        {
            "tool_id": str(tool_id or ""),
            "arguments": canonical_tool_reuse_arguments(arguments),
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _tool_failure_action_key(tool_id: str, arguments: Any) -> str:
    """Identify a failed action shape without ignoring its structural defect."""

    if str(tool_id or "") == "http_state_change_workflow" and isinstance(
        arguments, Mapping
    ):
        phases: dict[str, Any] = {}
        for phase in (
            "baseline",
            "change",
            "post_change_readback",
            "rollback",
            "readback",
        ):
            request = arguments.get(phase)
            if not isinstance(request, Mapping):
                continue
            body = request.get("body")
            if isinstance(body, Mapping):
                body_shape: Any = sorted(str(key) for key in body)
            elif isinstance(body, str) and body.strip():
                body_shape = sorted(
                    key for key, _value in parse_qsl(body, keep_blank_values=True)
                )
            else:
                body_shape = []
            multipart_fields = request.get("multipart_fields")
            multipart_file = request.get("multipart_file")
            phases[phase] = {
                "url": str(request.get("url") or request.get("target") or ""),
                "method": str(request.get("method") or "GET").upper(),
                "body_type": str(request.get("body_type") or ""),
                "body_fields": body_shape,
                "query_fields": sorted(
                    str(key)
                    for key in (request.get("query_params") or {})
                )
                if isinstance(request.get("query_params"), Mapping)
                else [],
                "multipart_fields": sorted(
                    str(key) for key in multipart_fields
                )
                if isinstance(multipart_fields, Mapping)
                else [],
                "multipart_file_field": (
                    str(multipart_file.get("name") or "")
                    if isinstance(multipart_file, Mapping)
                    else ""
                ),
                "assert_status": [
                    int(item)
                    for item in (
                        request.get("assert_status")
                        if isinstance(
                            request.get("assert_status"), (list, tuple, set)
                        )
                        else (request.get("assert_status"),)
                    )
                    if str(item).strip().isdigit()
                ],
                "has_contains_assertion": bool(
                    request.get("assert_contains")
                ),
                "has_not_contains_assertion": bool(
                    request.get("assert_not_contains")
                ),
            }
        effect_probe = arguments.get("effect_probe")
        if isinstance(effect_probe, Mapping):
            probe_arguments = effect_probe.get("arguments")
            script = (
                probe_arguments.get("script")
                if isinstance(probe_arguments, Mapping)
                else {}
            )
            actions = script.get("actions") if isinstance(script, Mapping) else []
            phases["effect_probe"] = {
                "tool_id": str(effect_probe.get("tool_id") or ""),
                "action_shapes": [
                    (
                        str(action.get("kind") or ""),
                        str(action.get("selector") or ""),
                    )
                    for action in actions or ()
                    if isinstance(action, Mapping)
                ],
            }
        return host_tool_reuse_key(str(tool_id), phases)

    if str(tool_id or "") != "browser_verify" or not isinstance(arguments, Mapping):
        return host_tool_reuse_key(tool_id, arguments)
    script = arguments.get("script")
    if isinstance(script, str):
        try:
            script = json.loads(script)
        except (TypeError, ValueError):
            script = {}
    actions = script.get("actions") if isinstance(script, Mapping) else script
    action_shape: list[tuple[str, str]] = []
    if isinstance(actions, list):
        for action in actions:
            if not isinstance(action, Mapping):
                continue
            kind = str(action.get("kind") or action.get("action") or "").strip().lower()
            if kind not in {"fill", "click", "wait"}:
                continue
            action_shape.append((kind, str(action.get("selector") or "").strip()))
    if not action_shape:
        return host_tool_reuse_key(tool_id, arguments)
    payload = json.dumps(
        {
            "tool_id": "browser_verify",
            "url": str(arguments.get("url") or arguments.get("target") or "").strip(),
            "actions": action_shape,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _browser_action_identity_arguments(arguments: Any) -> dict[str, Any]:
    """Normalize provider serialization without discarding action semantics."""

    args = arguments if isinstance(arguments, Mapping) else {}
    script = args.get("script")
    if isinstance(script, str):
        try:
            script = json.loads(script)
        except (TypeError, ValueError):
            script = {}
    identity: dict[str, Any] = {
        "url": str(args.get("url") or args.get("target") or "").strip(),
    }
    if isinstance(script, Mapping):
        identity["script"] = dict(script)
    elif script not in (None, "", []):
        identity["script"] = script
    for key in (
        "include",
        "load_cookie_jar_path",
        "cookie_jar_path",
        "auth_mode",
        "intentional_refresh",
        "fresh_observation",
        "reuse_policy",
    ):
        if key in args and args.get(key) not in (None, "", [], {}):
            identity[key] = args.get(key)
    return identity


def _tool_action_identity_key(tool_id: str, arguments: Any) -> str:
    """Stable action identity used by the no-progress breaker."""

    normalized_tool = str(tool_id or "").strip()
    if normalized_tool == "browser_verify":
        return host_tool_reuse_key(
            normalized_tool,
            _browser_action_identity_arguments(arguments),
        )
    return host_tool_reuse_key(normalized_tool, arguments)


def _compact_tool_repair_facts(repair: Mapping[str, Any] | None) -> dict[str, Any]:
    if not isinstance(repair, Mapping):
        return {}
    compact: dict[str, Any] = {}
    for key in (
        "schema_version",
        "failure_stage",
        "failed_action_kind",
        "failed_selector",
        "requested_field_name",
        "error_type",
    ):
        if str(repair.get(key) or "").strip():
            compact[key] = _bounded_text(repair.get(key), limit=240)
    if repair.get("failed_action_index") is not None:
        compact["failed_action_index"] = _non_negative_int(
            repair.get("failed_action_index")
        )
    if repair.get("error"):
        compact["error"] = _bounded_text(repair.get("error"), limit=600)
    available = repair.get("available_fields")
    if isinstance(available, (list, tuple)):
        compact["available_fields"] = [
            {
                "name": _bounded_text(row.get("name"), limit=120),
                "type": _bounded_text(row.get("type"), limit=80),
                "value": _bounded_text(row.get("value"), limit=240),
                "required": bool(row.get("required")),
                "selector": _bounded_text(row.get("selector"), limit=220),
            }
            for row in list(available)[:8]
            if isinstance(row, Mapping) and str(row.get("name") or "").strip()
        ]
    suggestions = _string_values(repair.get("suggested_selectors"))
    if suggestions:
        compact["suggested_selectors"] = suggestions[:6]
    if repair.get("instruction"):
        compact["instruction"] = _bounded_text(repair.get("instruction"), limit=500)
    for key, value in repair.items():
        lowered_key = str(key).lower()
        if key in compact or not any(
            token in lowered_key
            for token in (
                "actual",
                "available",
                "expected",
                "required",
                "missing",
                "unknown",
            )
        ):
            continue
        if isinstance(value, (list, tuple)):
            compact[str(key)] = [
                item
                if isinstance(item, bool | int | float)
                else _bounded_text(item, limit=240)
                for item in list(value)[:12]
            ]
        elif isinstance(value, Mapping):
            compact[str(key)] = [
                _bounded_text(item, limit=80) for item in list(value)[:16]
            ]
        else:
            compact[str(key)] = (
                value
                if isinstance(value, bool | int | float)
                else _bounded_text(value, limit=300)
            )
    return compact


def _tool_repair_facts_from_result(result: Mapping[str, Any]) -> dict[str, Any]:
    payload = _result_payload_mapping(result)
    repair = payload.get("repair_facts")
    if not isinstance(repair, Mapping):
        repair = result.get("repair_facts")
    if isinstance(repair, Mapping):
        return _compact_tool_repair_facts(repair)
    status = str(result.get("status") or "").strip().lower()
    if status not in {"invalid_arguments", "blocked"}:
        return {}
    available: dict[str, Any] = {}
    for key, value in payload.items():
        if any(
            token in str(key).lower()
            for token in ("available", "expected", "required", "missing", "unknown")
        ):
            if isinstance(value, (str, int, float, bool, list, tuple)):
                available[str(key)] = value
            elif isinstance(value, Mapping):
                available[str(key)] = list(value)[:16]
    return _compact_tool_repair_facts(
        {
            "schema_version": "netsec.tool_repair_facts/1",
            "failure_stage": (
                "tool_policy" if status == "blocked" else "tool_arguments"
            ),
            "failed_action_kind": str(result.get("tool_id") or ""),
            "error_type": status,
            "error": tool_result_summary(result, limit=800),
            "instruction": (
                "Use tool_detail or the structured available/required fields, then "
                "change the failing tool arguments before retrying."
            ),
            **available,
        }
    )


def _record_tool_repair_facts(
    state: HostTargetLoopState,
    results: Iterable[Mapping[str, Any]],
) -> None:
    """Persist failed action shapes and structured repair facts across result eviction."""

    previous = state.budget.get("tool_repair_facts")
    ledger = {
        str(key): dict(value)
        for key, value in (previous.items() if isinstance(previous, Mapping) else ())
        if isinstance(value, Mapping)
    }
    for result in results:
        status = str(result.get("status") or "").strip().lower()
        tool_id = str(result.get("tool_id") or "").strip()
        arguments = result.get("request_arguments") or result.get("arguments") or {}
        result_target = str(
            arguments.get("url") or arguments.get("target") or ""
        ).strip()
        key = _tool_failure_action_key(tool_id, arguments)
        if status in {"success", "completed", "ok"}:
            ledger.pop(key, None)
            active = state.budget.get("active_action_reflexion")
            if (
                isinstance(active, Mapping)
                and str(active.get("tool_id") or "") == tool_id
                and (
                    not str(active.get("target") or "").strip()
                    or str(active.get("target") or "").strip() == result_target
                )
                and str(active.get("signature") or "").strip()
            ):
                ledger.pop(str(active["signature"]), None)
            continue
        if status not in {"failed", "error", "timeout", "invalid_arguments", "blocked"}:
            continue
        repair = _tool_repair_facts_from_result(result)
        if not repair:
            # Transient transport failures need a bounded retry for the
            # reachability classifier. Structural repair reminders only apply
            # to actionable contract failures or explicit repair receipts.
            continue
        ledger[key] = {
            "tool_id": tool_id,
            "status": status,
            "summary": tool_result_summary(result, limit=500),
            "repair_facts": repair,
            "turn_index": _non_negative_int(result.get("turn_index")),
        }
    state.budget["tool_repair_facts"] = dict(list(ledger.items())[-128:])


def _append_action_reflexion_checkpoint(
    state: HostTargetLoopState,
    results: Iterable[Mapping[str, Any]],
) -> None:
    """Append one cache-safe repair reminder after a structural tool failure."""

    active = state.budget.get("active_action_reflexion")
    active = dict(active) if isinstance(active, Mapping) else {}
    latest_failure: dict[str, Any] = {}
    repaired_tool_id = ""
    for result in results:
        tool_id = str(result.get("tool_id") or "")
        status = str(result.get("status") or "").strip().lower()
        arguments = result.get("request_arguments") or result.get("arguments") or {}
        result_target = str(
            arguments.get("url") or arguments.get("target") or ""
        ).strip()
        if (
            status in {"success", "completed", "ok"}
            and active
            and tool_id == str(active.get("tool_id") or "")
            and (
                not str(active.get("target") or "").strip()
                or result_target == str(active.get("target") or "").strip()
            )
        ):
            repaired_tool_id = tool_id
            continue
        signature = _tool_failure_action_key(tool_id, arguments)
        repair = _tool_repair_facts_from_result(result)
        if not repair:
            continue
        latest_failure = {
            "signature": signature,
            "tool_id": tool_id,
            "target": str(
                arguments.get("url") or arguments.get("target") or ""
            ).strip(),
            "repair_facts": repair,
            "summary": tool_result_summary(result, limit=500),
        }
    if repaired_tool_id:
        if active:
            state.memory.append(
                {
                    "kind": "action_reflexion_resolved",
                    "signature": str(active.get("signature") or ""),
                    "tool_id": repaired_tool_id,
                    "attempt_count": _non_negative_int(active.get("attempt_count")),
                    "turn_index": state.turn_index,
                }
            )
        state.budget.pop("active_action_reflexion", None)
        active = {}
    if not latest_failure:
        return
    signature = str(latest_failure["signature"])
    attempts = (
        _non_negative_int(active.get("attempt_count")) + 1
        if str(active.get("signature") or "") == signature
        else 1
    )
    active = {
        **latest_failure,
        "attempt_count": attempts,
        "turn_index": state.turn_index,
        "status": "active",
    }
    state.budget["active_action_reflexion"] = active
    if attempts > 2:
        return
    repair_facts = latest_failure["repair_facts"]
    repair_facts = repair_facts if isinstance(repair_facts, Mapping) else {}
    compact_repair_facts = {
        key: repair_facts.get(key)
        for key in (
            "failure_stage",
            "failed_action_kind",
            "error_type",
            "error",
            "instruction",
            "available_form_action",
            "available_form_method",
            "expected_baseline_status",
            "actual_baseline_status",
            "expected_change_status",
            "actual_change_status",
            "expected_readback_status",
            "actual_readback_status",
        )
        if repair_facts.get(key) not in (None, "", [], {})
    }
    available_fields = [
        {
            key: row.get(key)
            for key in ("name", "field", "type", "required")
            if row.get(key) not in (None, "", [], {})
        }
        for row in repair_facts.get("available_fields") or ()
        if isinstance(row, Mapping)
    ][:12]
    if available_fields:
        compact_repair_facts["available_fields"] = available_fields
    for key in ("missing", "available_request_fields", "suggested_selectors"):
        values = [
            _bounded_text(str(item), limit=120)
            for item in repair_facts.get(key) or ()
            if str(item).strip()
        ][:12]
        if values:
            compact_repair_facts[key] = values
    compact_repair_facts["error"] = _bounded_text(
        str(repair_facts.get("error") or ""), limit=500
    )
    compact_repair_facts["instruction"] = _bounded_text(
        str(repair_facts.get("instruction") or ""), limit=500
    )
    state.transcript.append(
        {
            "role": "user",
            "content": json.dumps(
                {
                    "kind": "action_reflexion_required",
                    "attempt_count": attempts,
                    "failure_signature": signature,
                    "repair_facts": compact_repair_facts,
                    "instruction": (
                        "Before the next target action, use the structured repair facts. "
                        "Do not repeat the same failed tool argument/action shape with only "
                        "a changed payload marker. Change the failing fields or selector; "
                        "optionally call tool_detail. Use intentional_refresh=true only "
                        "after a relevant state change."
                    ),
                    "cache_policy": "append_only_volatile_tail",
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        }
    )


def _record_browser_no_effect_attempts(
    state: HostTargetLoopState,
    results: Iterable[Mapping[str, Any]],
) -> None:
    """Stop a sink from consuming turns when only the marker changes."""

    attempts = {
        str(target): dict(row)
        for target, row in (state.budget.get("browser_no_effect_attempts") or {}).items()
        if str(target).strip() and isinstance(row, Mapping)
    }
    for result in results:
        if str(result.get("tool_id") or "") != "browser_verify":
            continue
        payload = _result_payload_mapping(result)
        arguments = _tool_request_arguments(result, payload)
        target = _canonical_endpoint(
            arguments.get("url") or arguments.get("target") or payload.get("url")
        )
        if not target:
            continue
        if bool(payload.get("execution_observed")):
            attempts.pop(target, None)
            continue
        evaluations = [
            row
            for row in payload.get("evaluations") or ()
            if isinstance(row, Mapping) and row.get("kind") == "expect"
        ]
        if not evaluations or payload.get("error"):
            continue
        signature = hashlib.sha256(
            json.dumps(evaluations, ensure_ascii=False, sort_keys=True, default=str).encode(
                "utf-8"
            )
        ).hexdigest()[:16]
        row = dict(attempts.get(target) or {})
        signatures = list(dict.fromkeys((*_string_values(row.get("signatures")), signature)))[-8:]
        count = len(signatures)
        attempts[target] = {
            "attempt_count": count,
            "signatures": signatures,
            "turn_index": state.turn_index,
        }
        sample = " ".join(
            (
                str(payload.get("final_url") or ""),
                str(payload.get("text_sample") or ""),
            )
        )
        encoded_syntax_detected = bool(
            re.search(r"%(?:2f|3d|23|3f)", sample, re.IGNORECASE)
        )
        encoding_reminder_due = bool(
            encoded_syntax_detected and not row.get("encoding_reminder_emitted")
        )
        repeated_miss_due = bool(
            count >= 2
            and count % 2 == 0
            and not row.get("encoding_reminder_emitted")
        )
        if not encoding_reminder_due and not repeated_miss_due:
            continue
        if encoding_reminder_due:
            attempts[target] = {
                **attempts[target],
                "encoding_reminder_emitted": True,
            }
        state.transcript.append(
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "kind": "browser_execution_reflexion_required",
                        "target": target,
                        "attempt_count": count,
                        "encoded_reserved_syntax_detected": (
                            encoded_syntax_detected
                        ),
                        "instruction": (
                            "Two distinct browser payload attempts on this sink did not "
                            "satisfy an execution assertion. Do not keep changing only the "
                            "marker. Inspect final_url/text_sample for URL encoding or parser "
                            "context, change the proof method, or switch to another mandatory "
                            "proof surface. Keep parser and attribute separators such as "
                            "'/', '=', and tag delimiters literal when the sink uses "
                            "decodeURI (it preserves encoded reserved separators). Cookie "
                            "reads and plain reflection are not execution."
                        ),
                        "cache_policy": "append_only_volatile_tail",
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            }
        )
    state.budget["browser_no_effect_attempts"] = dict(list(attempts.items())[-16:])


def _successful_result_may_change_target_state(result: Mapping[str, Any]) -> bool:
    """Whether a successful prior action makes a later reread meaningful.

    The stale-read breaker must not equate "same URL was read before" with
    "the page cannot have changed".  State writes can arrive through a login,
    governed transaction, generic HTTP mutation or a browser click.  This
    predicate is intentionally about the action that ran, not about assuming a
    particular target or proof lane.
    """

    if str(result.get("status") or "").strip().lower() not in {
        "success",
        "completed",
        "ok",
    }:
        return False
    tool_id = str(result.get("tool_id") or "").strip().lower()
    if tool_id in {"web_login_form", "http_state_change_workflow"}:
        return True
    arguments = result.get("request_arguments") or result.get("arguments")
    arguments = arguments if isinstance(arguments, Mapping) else {}
    method = str(arguments.get("method") or "").strip().upper()
    if method and method not in {"GET", "HEAD", "OPTIONS"}:
        return True
    if tool_id == "browser_verify":
        script = arguments.get("script")
        text = (
            json.dumps(script, ensure_ascii=False, default=str)
            if isinstance(script, (Mapping, list, tuple))
            else str(script or "")
        ).casefold()
        if '"kind": "click"' in text or '"action": "click"' in text:
            return True
    for fact in result.get("typed_evidence_facts") or ():
        if not isinstance(fact, Mapping):
            continue
        if str(fact.get("kind") or "").strip().lower() in {
            "authenticated_session",
            "credential_accepted",
            "csrf_state_change",
            "state_change_readback",
            "upload_acceptance",
            "upload_readback",
        }:
            return True
    return False


def _proof_tail_turn_allowance(*surface_groups: Iterable[Any]) -> int:
    """Scale the final proof allowance to the number of distinct live surfaces.

    Each unresolved surface may need one observation and one proof action. A
    single six-turn tail was too short when several mandatory surfaces were
    still live at the proof boundary. Keep the allowance bounded and deduplicate
    by endpoint so broad state/input debt on one page cannot inflate it.
    """

    endpoints: set[str] = set()
    for rows in surface_groups:
        for row in rows or ():
            if isinstance(row, Mapping):
                endpoint = (
                    row.get("endpoint")
                    or row.get("target")
                    or row.get("url")
                    or ""
                )
            else:
                endpoint = row
            key = _canonical_endpoint(endpoint)
            if key:
                endpoints.add(key)
    return min(
        _MAX_PROOF_TAIL_TURNS,
        max(_PROOF_TAIL_TURNS, len(endpoints) * 2),
    )


def _execution_observation_control(
    result: Mapping[str, Any],
    call: Mapping[str, Any],
) -> dict[str, Any]:
    """Carry an explicit freshness decision into the durable result audit."""

    arguments = call.get("arguments")
    arguments = arguments if isinstance(arguments, Mapping) else {}
    existing = result.get("observation_control")
    existing = dict(existing) if isinstance(existing, Mapping) else {}
    fresh = bool(
        call.get("fresh_observation")
        or arguments.get("fresh_observation")
        or existing.get("fresh_observation")
    )
    reuse_policy = str(
        call.get("reuse_policy")
        or arguments.get("reuse_policy")
        or existing.get("reuse_policy")
        or "reuse_read_only"
    )
    if not fresh and reuse_policy != "refresh" and not existing:
        return {}
    return {
        **existing,
        "fresh_observation": fresh,
        "reuse_policy": reuse_policy,
    }


def _state_change_is_relevant_to_read(
    read_arguments: Any,
    state_result: Mapping[str, Any],
) -> bool:
    """Whether a prior state change can invalidate this exact read."""

    if not _successful_result_may_change_target_state(state_result):
        return False
    read_args = read_arguments if isinstance(read_arguments, Mapping) else {}
    read_url = str(read_args.get("url") or read_args.get("target") or "").strip()
    state_args = state_result.get("request_arguments") or state_result.get("arguments")
    state_args = state_args if isinstance(state_args, Mapping) else {}
    change = state_args.get("change") if isinstance(state_args.get("change"), Mapping) else {}
    state_url = str(
        change.get("url")
        or change.get("target")
        or state_args.get("url")
        or state_args.get("target")
        or ""
    ).strip()
    tool_id = str(state_result.get("tool_id") or "")
    if not read_url:
        return False
    if not state_url:
        # A successful form login without an explicit URL is a session-wide
        # state change; the target identity is already constrained by the Host
        # state. Treat it as relevant rather than replaying the stale read.
        return tool_id == "web_login_form"
    if _origin_key(read_url) != _origin_key(state_url):
        return False
    if tool_id == "web_login_form":
        return True
    if tool_id == "http_state_change_workflow":
        change_text = json.dumps(change, ensure_ascii=False, default=str).casefold()
        if any(
            marker in change_text
            for marker in (
                "password_new",
                "password_conf",
                "change_password",
                "change-password",
                "security_level",
                "seclev_submit",
                "role",
                "session",
            )
        ):
            # Credential, role, security-level and session writes can affect
            # sibling resources even when the mutation endpoint differs from
            # the later oracle endpoint.
            return True
    read_path = urlparse(read_url).path.rstrip("/") or "/"
    state_path = urlparse(state_url).path.rstrip("/") or "/"
    return (
        read_path == state_path
        or read_path.startswith(state_path + "/")
        or state_path.startswith(read_path + "/")
    )


def _resource_read_uri(arguments: Any) -> str:
    if not isinstance(arguments, Mapping):
        return ""
    return str(arguments.get("uri") or arguments.get("resource_uri") or "").strip()


def _resource_read_turns_by_uri(state: HostTargetLoopState) -> dict[str, list[int]]:
    """Recover per-artifact read history from durable read receipts."""

    history: dict[str, list[int]] = {}
    receipts = state.budget.get("read_receipts")
    items = receipts.get("items") if isinstance(receipts, Mapping) else {}
    if not isinstance(items, Mapping):
        return history
    for receipt in items.values():
        if not isinstance(receipt, Mapping):
            continue
        if str(receipt.get("tool_id") or "") != "resource_read":
            continue
        if str(receipt.get("status") or "").strip().lower() not in {
            "success",
            "completed",
            "ok",
            "reused_prior_result",
        }:
            continue
        uri = _resource_read_uri(receipt.get("request_arguments"))
        if not uri:
            continue
        history.setdefault(uri, []).append(
            _non_negative_int(receipt.get("turn_index"))
        )
    return history


def _resource_read_refresh_allowed(
    state: HostTargetLoopState,
    arguments: Any,
    prior_turns: Iterable[int],
) -> bool:
    """Allow a third read only for an explicit refresh after target mutation."""

    if not isinstance(arguments, Mapping):
        return False
    requested = bool(arguments.get("fresh_observation")) or str(
        arguments.get("reuse_policy") or ""
    ).strip().lower() == "refresh"
    if not requested:
        return False
    last_turn = max((int(turn) for turn in prior_turns), default=0)
    return any(
        _successful_result_may_change_target_state(result)
        and _non_negative_int(result.get("turn_index")) > last_turn
        for result in state.recent_results
        if isinstance(result, Mapping)
    )


def _bounded_resource_read_batch(
    state: HostTargetLoopState,
    calls: Iterable[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Cap artifact reads globally and per artifact across the Host session."""

    used = _non_negative_int(state.budget.get("resource_reads_used"))
    remaining = max(0, _MAX_HOST_RESOURCE_READS - used)
    read_turns = _resource_read_turns_by_uri(state)
    allowed: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    for index, raw in enumerate(calls):
        call = dict(raw)
        if str(call.get("tool_id") or "") != "resource_read":
            allowed.append(call)
            continue
        arguments = call.get("arguments")
        uri = _resource_read_uri(arguments)
        prior_turns = list(read_turns.get(uri, ())) if uri else []
        if uri and len(prior_turns) >= _MAX_HOST_RESOURCE_READS_PER_URI:
            if not _resource_read_refresh_allowed(state, arguments, prior_turns):
                call_id = str(call.get("call_id") or f"call-{index + 1}")
                blocked.append(
                    {
                        "call_id": call_id,
                        "tool_id": "resource_read",
                        "status": "blocked",
                        "summary": (
                            "artifact_read_limit_reached: "
                            f"{uri} has already been opened "
                            f"{len(prior_turns)} times in this run. Use typed evidence "
                            "facts and existing evidence refs. A further read requires "
                            "fresh_observation=true after a successful target-state change."
                        ),
                        "payload": {
                            "uri": uri,
                            "read_count": len(prior_turns),
                            "limit": _MAX_HOST_RESOURCE_READS_PER_URI,
                            "error": "artifact_read_limit_reached",
                        },
                        "artifact_refs": {},
                        "evidence_refs": [],
                        "evidence_records": [],
                        "request_arguments": dict(arguments or {}),
                        "envelope_id": "",
                        "envelope": {},
                        "error": "artifact_read_limit_reached",
                        "duration_ms": 0,
                    }
                )
                continue
        if remaining > 0:
            remaining -= 1
            if uri:
                read_turns.setdefault(uri, []).append(state.turn_index)
            allowed.append(call)
            continue
        call_id = str(call.get("call_id") or f"call-{index + 1}")
        blocked.append(
            {
                "call_id": call_id,
                "tool_id": "resource_read",
                "status": "blocked",
                "summary": (
                    f"resource_read_budget_exhausted: used {used}/"
                    f"{_MAX_HOST_RESOURCE_READS} artifact reads for this Host session. "
                    "Use the typed evidence facts and artifact summaries already in state; "
                    "continue target testing or submit a claim from existing refs."
                ),
                "payload": {
                    "budget": _MAX_HOST_RESOURCE_READS,
                    "used": used,
                    "error": "resource_read_budget_exhausted",
                },
                "artifact_refs": {},
                "evidence_refs": [],
                "evidence_records": [],
                "request_arguments": dict(call.get("arguments") or {}),
                "envelope_id": "",
                "envelope": {},
                "error": "resource_read_budget_exhausted",
                "duration_ms": 0,
            }
        )
    return allowed, blocked


def _read_receipt_epoch(state: HostTargetLoopState) -> int:
    return _non_negative_int(state.budget.get("transcript_compaction_epoch"))


def host_read_receipt_for(
    state: HostTargetLoopState,
    tool_id: str,
    arguments: Any,
) -> dict[str, Any] | None:
    """Return a prior exact read in the current context generation.

    The receipt stores pointers and a bounded summary, not a second copy of the
    artifact. ``fresh_observation=true`` or ``reuse_policy=refresh`` remains the
    explicit way to re-read bytes after compaction or target state change.
    """

    normalized_tool = str(tool_id or "").strip()
    if not _read_receipt_eligible(normalized_tool, arguments):
        return None
    ledger = state.budget.get("read_receipts")
    if not isinstance(ledger, Mapping):
        return None
    if (
        not _read_receipt_is_immutable(normalized_tool, arguments)
        and _non_negative_int(ledger.get("epoch")) != _read_receipt_epoch(state)
    ):
        return None
    items = ledger.get("items")
    if not isinstance(items, Mapping):
        return None
    receipt = items.get(host_tool_reuse_key(normalized_tool, arguments))
    return dict(receipt) if isinstance(receipt, Mapping) else None


def _read_receipt_eligible(tool_id: str, arguments: Any) -> bool:
    """Whether an exact prior read can be reused without losing proof value.

    Curl is a transport wrapper, so receipts are limited to state-neutral GET
    and HEAD observations. Mutating POST/PUT/PATCH/DELETE calls and browser
    execution always require a fresh action.
    """

    if tool_id not in _READ_RECEIPT_TOOL_IDS:
        return False
    if tool_id != "curl_http_probe":
        return True
    args = arguments if isinstance(arguments, Mapping) else {}
    return str(args.get("method") or "GET").strip().upper() in {"GET", "HEAD"}


def _read_receipt_is_immutable(tool_id: str, arguments: Any) -> bool:
    """Whether an exact read remains useful after transcript compaction."""

    if tool_id == "curl_http_probe":
        return True
    if tool_id != "resource_read":
        return False
    args = arguments if isinstance(arguments, Mapping) else {}
    uri = str(args.get("uri") or args.get("resource_uri") or "").strip().lower()
    if not uri:
        return False
    # Use an allowlist, not a blacklist: resource_reader also exposes dynamic
    # task contexts, MCP resources and live inventories whose URI names are not
    # enumerable here. Only exact stored observations may survive compaction.
    return uri.lstrip("/").startswith(
        (
            "artifacts/",
            "netsec://artifacts/",
            "netsec://evidence/",
            "netsec://tool-result-envelope/",
            "netsec://event/",
        )
    )


def _record_read_receipts(
    state: HostTargetLoopState,
    results: Iterable[Mapping[str, Any]],
) -> None:
    """Persist compact exact-read receipts beyond the bounded result tail."""

    epoch = _read_receipt_epoch(state)
    previous = state.budget.get("read_receipts")
    items: dict[str, Any] = {}
    if isinstance(previous, Mapping) and isinstance(previous.get("items"), Mapping):
        if _non_negative_int(previous.get("epoch")) == epoch:
            items = dict(previous["items"])
        else:
            # Exact curl GET/HEAD and immutable artifact-read receipts remain
            # valid across transcript compaction: they contain a bounded summary
            # and evidence handles, not a copy of the compacted body. Dynamic
            # workboard reads still expire so a changed state is never replayed.
            items = {
                str(key): value
                for key, value in previous["items"].items()
                if isinstance(value, Mapping)
                and _read_receipt_is_immutable(
                    str(value.get("tool_id") or ""),
                    value.get("request_arguments"),
                )
            }
    for result in results:
        tool_id = str(result.get("tool_id") or "").strip()
        arguments = result.get("request_arguments")
        if not _read_receipt_eligible(tool_id, arguments):
            continue
        if not tool_result_observed(result):
            continue
        key = host_tool_reuse_key(tool_id, arguments)
        artifact_refs = result.get("artifact_refs")
        items[key] = {
            "tool_id": tool_id,
            "status": "success",
            "call_id": str(result.get("call_id") or ""),
            "request_arguments": canonical_tool_reuse_arguments(arguments),
            "summary": tool_result_summary(result, limit=320),
            "artifact_refs": (
                {
                    str(name): str(uri)
                    for name, uri in list(artifact_refs.items())[:2]
                }
                if isinstance(artifact_refs, Mapping)
                else {}
            ),
            "evidence_refs": _string_values(result.get("evidence_refs"))[:4],
            "envelope_id": str(result.get("envelope_id") or ""),
            "turn_index": _non_negative_int(result.get("turn_index")),
            "receipt_epoch": epoch,
        }
    state.budget["read_receipts"] = {
        "schema_version": "netsec.host_read_receipts/1",
        "epoch": epoch,
        "items": dict(list(items.items())[-_MAX_READ_RECEIPTS:]),
    }


def _resource_read_uris_from_receipts(
    state: HostTargetLoopState,
) -> set[str]:
    receipts = state.budget.get("read_receipts")
    items = receipts.get("items") if isinstance(receipts, Mapping) else {}
    if not isinstance(items, Mapping):
        return set()
    uris: set[str] = set()
    for value in items.values():
        if not isinstance(value, Mapping):
            continue
        if str(value.get("tool_id") or "") != "resource_read":
            continue
        arguments = value.get("request_arguments")
        uri = (
            str(arguments.get("uri") or "").strip()
            if isinstance(arguments, Mapping)
            else ""
        )
        if uri:
            uris.add(uri)
    return uris


def _record_artifact_read_efficiency(
    state: HostTargetLoopState,
    results: Iterable[Mapping[str, Any]],
    *,
    prior_resource_uris: set[str],
) -> None:
    """Warn on repeated artifact reads without blocking legitimate deep reads."""

    repeated: list[str] = []
    seen_now: set[str] = set()
    for result in results:
        if str(result.get("tool_id") or "") != "resource_read":
            continue
        if not tool_result_observed(result):
            continue
        arguments = result.get("request_arguments")
        uri = (
            str(arguments.get("uri") or "").strip()
            if isinstance(arguments, Mapping)
            else ""
        )
        if not uri:
            continue
        if uri in prior_resource_uris or uri in seen_now:
            repeated.append(uri)
        seen_now.add(uri)
    if not repeated:
        return
    unique_repeated = sorted(set(repeated))
    total = _non_negative_int(state.budget.get("artifact_repeat_read_count")) + len(
        repeated
    )
    state.budget["artifact_repeat_read_count"] = total
    signature = hashlib.sha256(
        json.dumps(unique_repeated, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    if (
        str(state.budget.get("artifact_read_efficiency_signature") or "")
        == signature
        and total
        - _non_negative_int(
            state.budget.get("artifact_read_efficiency_notice_count")
        )
        < 2
    ):
        return
    state.budget["artifact_read_efficiency_signature"] = signature
    state.budget["artifact_read_efficiency_notice_count"] = total
    state.transcript.append(
        {
            "role": "user",
            "content": json.dumps(
                {
                    "kind": "artifact_read_efficiency_checkpoint",
                    "repeated_artifact_uris": unique_repeated[:6],
                    "repeat_count": len(repeated),
                    "instruction": (
                        "These artifacts were already read. Consume their typed evidence "
                        "facts or prior excerpts first. If exact bytes are still required, "
                        "combine every remaining marker into one bounded regex/range read "
                        "instead of issuing adjacent reads."
                    ),
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        }
    )


def _result_is_target_facing(
    state: HostTargetLoopState,
    result: Mapping[str, Any],
) -> bool:
    tool_id = str(result.get("tool_id") or "").strip()
    if tool_id in _TARGET_TRANSPORT_TOOL_IDS:
        return True
    arguments = result.get("request_arguments")
    if not isinstance(arguments, Mapping):
        return False
    target = urlparse(state.target)
    origin = (
        f"{target.scheme}://{target.netloc}".lower()
        if target.scheme and target.netloc
        else state.target.lower().rstrip("/")
    )
    rendered = json.dumps(arguments, ensure_ascii=False, sort_keys=True, default=str).lower()
    if origin and origin in rendered:
        return True
    if target.netloc and target.netloc.lower() in rendered:
        return True
    return False


def _result_transport_failure(result: Mapping[str, Any]) -> bool:
    status = str(result.get("status") or "").strip().lower()
    if status not in {"failed", "error", "timeout"}:
        return False
    text = " ".join(
        str(result.get(key) or "")
        for key in ("error", "summary", "stdout", "stderr")
    ).lower()
    if str(result.get("tool_id") or "") == "browser_verify":
        payload = _result_payload_mapping(result)
        failure_stage = str(payload.get("failure_stage") or "").strip().lower()
        if failure_stage == "browser_action":
            return False
        if failure_stage == "browser_navigation":
            return True
        # A selector/action failure proves the browser reached a page but the
        # proposed DOM contract was wrong. It is repairable proof-lane work,
        # not evidence that the target host is unavailable.
        if any(marker in text for marker in _BROWSER_ACTION_FAILURE_MARKERS):
            return False
        if _BROWSER_NAVIGATION_TIMEOUT.search(text):
            return True
        return any(marker in text for marker in _BROWSER_NETWORK_FAILURE_MARKERS)
    return any(marker in text for marker in _TARGET_TRANSPORT_ERROR_MARKERS)


def _record_target_reachability_outcomes(
    state: HostTargetLoopState,
    results: Iterable[Mapping[str, Any]],
) -> bool:
    """Stop target probing after consecutive transport-level dead ends.

    One slow payload is not an outage. Two consecutive target batches with at
    least one transport failure and no successful target response are enough to
    close target tools and move into model-owned blocked/coverage settlement.
    This prevents a repair claim from turning an infrastructure outage into an
    unbounded retry loop.
    """

    target_results = [
        result
        for result in results
        if isinstance(result, Mapping) and _result_is_target_facing(state, result)
    ]
    if not target_results:
        return False
    attempted = [
        result
        for result in target_results
        if str(result.get("status") or "").strip().lower()
        not in {"blocked", "invalid_arguments", "reused_prior_result"}
    ]
    if not attempted:
        return False
    successful = [
        result
        for result in attempted
        if tool_result_observed(result)
    ]
    unreachable = [
        result for result in attempted if _result_transport_failure(result)
    ]
    if successful:
        state.budget["target_unreachable_streak"] = 0
        state.budget.pop("last_target_success_turn", None)
        state.budget["last_target_success_turn"] = state.turn_index
        return False
    if not unreachable or len(unreachable) != len(attempted):
        return False
    streak = _non_negative_int(state.budget.get("target_unreachable_streak")) + 1
    state.budget["target_unreachable_streak"] = streak
    state.budget["target_unreachable_last_call_ids"] = [
        str(result.get("call_id") or "")
        for result in unreachable[-12:]
        if str(result.get("call_id") or "")
    ]
    state.budget["target_unreachable_last_evidence_refs"] = list(
        dict.fromkeys(
            ref
            for result in unreachable[-12:]
            for ref in _string_values(result.get("evidence_refs"))
        )
    )[:24]
    if streak < _TARGET_UNREACHABLE_SETTLEMENT_THRESHOLD:
        return False
    if bool(state.budget.get("target_unreachable")):
        return False
    blocked_ids = _terminalize_unresolved_obligations(
        state,
        reason="target_unreachable",
    )
    state.budget["target_unreachable"] = {
        "schema_version": "netsec.target_unreachable/1",
        "detected_turn": state.turn_index,
        "consecutive_failed_batches": streak,
        "call_ids": list(state.budget.get("target_unreachable_last_call_ids") or ()),
        "evidence_refs": list(
            state.budget.get("target_unreachable_last_evidence_refs") or ()
        ),
        "blocked_obligation_ids": list(blocked_ids),
        "policy": "target_tools_closed_until_runtime_restart_or_budget_raise",
    }
    state.budget.pop("claim_repair_active", None)
    state.budget.pop("claim_repair_tool_turns_remaining", None)
    state.budget.pop("claim_repair_tool_calls_remaining", None)
    state.memory.append(
        {
            "kind": "target_unreachable_settlement",
            "reason": "consecutive_transport_failures",
            "turn_index": state.turn_index,
            "blocked_obligation_ids": list(blocked_ids),
            "evidence_refs": list(
                state.budget["target_unreachable"]["evidence_refs"]
            ),
        }
    )
    return True


_EVIDENCE_REFERENCE_PATTERN = re.compile(
    r"(?:netsec://evidence/)?(?:ev|evidence)_[A-Za-z0-9_./:-]+",
    re.IGNORECASE,
)
_EVIDENCE_SUFFIX_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_]):([A-Fa-f0-9]{8,}|[A-Za-z0-9_-]{16,})\b"
)


def _evidence_reference_aliases(value: Any) -> set[str]:
    """Return the evidence-reference spellings a model may cite.

    Models commonly cite one full id followed by abbreviated suffixes, for
    example ``ev_tool_run:abc..., :def...``. The suffix is still a concrete
    evidence citation, not prose. Keep the full id and the stable suffix so a
    coverage bridge can match accepted obligation evidence without treating
    arbitrary text as evidence.
    """

    aliases: set[str] = set()
    for text in _string_values(value):
        aliases.add(text)
        for raw in _EVIDENCE_REFERENCE_PATTERN.findall(text):
            ref = str(raw).strip().strip(".,;()[]{}<>`'\"")
            if not ref:
                continue
            aliases.add(ref)
            if ref.startswith(_EVIDENCE_RESOURCE_PREFIX):
                aliases.add(ref[len(_EVIDENCE_RESOURCE_PREFIX) :].strip("/"))
            if ":" in ref:
                suffix = ref.rsplit(":", 1)[-1].strip()
                if len(suffix) >= 8:
                    aliases.add(suffix)
        for suffix in _EVIDENCE_SUFFIX_PATTERN.findall(text):
            aliases.add(str(suffix))
    return aliases


def _reconcile_claim_evidence_refs(
    state: HostTargetLoopState,
    row: dict[str, Any],
) -> list[str]:
    """Drop impossible evidence citations from a model-authored claim.

    A claim cannot prove anything from an id absent from the evidence ledger.
    This is transport/schema normalization, not accepting the claim: valid refs
    remain, and the verdict still belongs to the Judge.
    """

    known_refs = set(_string_values(getattr(state, "evidence_refs", ())))
    known_refs.update(str(key) for key in getattr(state, "evidence_index", {}))
    for collection in (
        getattr(state, "evidence_facts", ()),
        getattr(state, "recent_results", ()),
        getattr(state, "evidence_opportunities", ()),
    ):
        for item in collection or ():
            if isinstance(item, Mapping):
                known_refs.update(_string_values(item.get("evidence_refs")))
    if not known_refs:
        return _string_values(row.get("evidence_refs") or row.get("evidence_ref"))
    known_aliases = {
        alias
        for reference in known_refs
        for alias in _evidence_reference_aliases(reference)
    }
    canonical: list[str] = []
    unresolved: list[str] = []
    for reference in _string_values(
        row.get("evidence_refs") or row.get("evidence_ref")
    ):
        if _evidence_reference_aliases(reference).intersection(known_aliases):
            canonical.append(reference)
            continue
        prefix_matches = [
            known
            for known in known_refs
            if known.startswith(reference) or reference.startswith(known)
        ]
        if len(prefix_matches) == 1:
            canonical.append(prefix_matches[0])
        else:
            canonical.append(reference)
            unresolved.append(reference)
    row["evidence_refs"] = list(dict.fromkeys(canonical))
    if unresolved:
        row["unresolved_evidence_refs"] = list(dict.fromkeys(unresolved))
    return row["evidence_refs"]


def _non_negative_int(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _latest_accepted_evidence_turn(state: HostTargetLoopState) -> int:
    """Latest Judge turn that accepted target-bound evidence on a finding.

    This replaces the retired platform promotion timestamp: accepted state and
    its turn index now live on the canonical obligation row itself.
    """

    turns: list[int] = []
    for row in state.obligations.values():
        if not isinstance(row, Mapping):
            continue
        if str(row.get("status") or "").strip().lower() != "accepted":
            continue
        if not _string_values(row.get("evidence_refs")):
            continue
        claim_kind = str(row.get("claim_kind") or "finding").strip().lower()
        if claim_kind != "finding":
            continue
        turn = _non_negative_int(
            row.get("evidence_turn_index") or row.get("judged_turn_index")
        )
        if turn > 0:
            turns.append(turn)
    return max(turns, default=0)


def _latest_typed_evidence_turn(state: HostTargetLoopState) -> int:
    """Latest turn that produced a durable typed target fact."""

    return max(
        (
            _non_negative_int(row.get("turn_index"))
            for row in state.evidence_facts
            if isinstance(row, Mapping)
        ),
        default=0,
    )


def _settlement_budget_reserve(
    token_budget: int,
    settlement_turns: int = 1,
) -> int:
    """Reserve enough budget for bounded coverage batches plus finish.

    A single 64K tail was exhausted before even one settlement model turn on
    r52: proof used the reserve down to zero, then the loop immediately stopped
    with 13 proof-relevant inputs still unreviewed. Reserve up to six closure
    turns at a measured per-turn ceiling, while never taking more than half of
    a small budget.
    """

    if token_budget <= 0:
        return 0
    turns = min(6, max(1, int(settlement_turns)))
    per_turn = min(128_000, max(32_000, int(token_budget * 0.08)))
    half = token_budget // 2
    floor = min(64_000, max(512, half))
    return min(token_budget, max(floor, min(turns * per_turn, half)))


def reopen_host_settlement_after_budget_raise(
    state: HostTargetLoopState,
    previous_budget: Mapping[str, Any],
) -> str:
    """Reopen proof only when an operator raised the budget that closed it.

    Settlement is a one-way boundary for ordinary checkpoint resume; otherwise
    an interrupted final turn could silently turn back into unbounded probing.
    An explicit budget increase is different: the operator has supplied the
    resource that was missing, so the same target session may continue.  The
    comparison is against both the immediately previous envelope value and the
    value recorded at settlement time.
    """

    if not bool(state.budget.get("settlement_mode")):
        return ""
    token_budget = _non_negative_int(state.budget.get("per_run_token_budget"))
    previous_token_budget = _non_negative_int(previous_budget.get("per_run_token_budget"))
    recorded_token_budget = _non_negative_int(
        state.budget.get("settlement_basis_per_run_token_budget")
    )
    token_raised = token_budget > max(previous_token_budget, recorded_token_budget)
    max_turns = _non_negative_int(state.budget.get("max_turns"))
    previous_max_turns = _non_negative_int(previous_budget.get("max_turns"))
    recorded_max_turns = _non_negative_int(
        state.budget.get("settlement_basis_max_turns")
    )
    turns_raised = max_turns > max(previous_max_turns, recorded_max_turns)
    remaining_key = next(
        (
            key
            for key in ("claim_uncached_remaining", "engagement_uncached_remaining")
            if key in state.budget
        ),
        "",
    )
    remaining_raised = False
    if remaining_key:
        remaining = _non_negative_int(state.budget.get(remaining_key))
        previous_remaining = _non_negative_int(previous_budget.get(remaining_key))
        recorded_remaining = _non_negative_int(
            state.budget.get("settlement_basis_engagement_uncached_remaining")
        )
        remaining_raised = remaining > max(previous_remaining, recorded_remaining)
    handoff_reason = str(state.budget.get("proof_budget_handoff_reason") or "")
    if handoff_reason == "proof_turn_budget_exhausted":
        reopen_reason = "proof_turn_budget_increased" if turns_raised else ""
    elif handoff_reason == "engagement_uncached_budget_reserve":
        reopen_reason = (
            "engagement_uncached_budget_increased" if remaining_raised else ""
        )
    else:
        reopen_reason = (
            "per_run_token_budget_increased"
            if token_raised
            else (
                "engagement_uncached_budget_increased"
                if remaining_raised
                else ("proof_turn_budget_increased" if turns_raised else "")
            )
        )
    if not reopen_reason:
        return ""
    if state.terminal_status == "budget_exhausted":
        # An explicit resource increase is the operator's authorization to
        # reopen the run. Keeping the terminal status while clearing
        # settlement_mode made the next state persistence write nonterminal
        # over a terminal checkpoint and fail before the resumed model call.
        state.terminal_status = ""
        state.budget.pop("exhausted_reason", None)
        state.budget.pop("terminal_reason", None)
    # ``prove`` is a claim goal, not a Host phase label.  Legacy settlement
    # checkpoints without a recorded phase must reopen in a valid proof phase;
    # writing the old fallback made the next state validation fail at close.
    previous_phase = str(state.budget.get("settlement_phase_before") or "verify")
    if previous_phase not in _PHASE_LABELS:
        previous_phase = "verify"
    for key in (
        "settlement_mode",
        "max_settlement_turns",
        "settlement_token_reserve",
        "proof_budget_handoff_done",
        "proof_budget_handoff_turn",
        "proof_budget_handoff_reason",
        "settlement_phase_before",
        "settlement_basis_per_run_token_budget",
        "settlement_basis_max_turns",
        "settlement_basis_engagement_uncached_remaining",
    ):
        state.budget.pop(key, None)
    state.budget["settlement_reopened_reason"] = reopen_reason
    state.budget["proof_tail_reentry_authorized"] = True
    state.budget["settlement_reentry_reason"] = reopen_reason
    state.loop_condition = ""
    state.pending_tool_calls = []
    state.phase_label = previous_phase
    _record_context_metric(
        state,
        {
            "kind": "settlement_reopened_by_budget_raise",
            "reason": reopen_reason,
        }
    )
    return reopen_reason


def reopen_failed_host_target_after_resume(state: HostTargetLoopState) -> bool:
    """Reopen an explicitly retried failed target session from typed state.

    A failed contract-repair turn is execution history, not a permanent target
    verdict. The normal checkpoint loader used to return the same failed state
    immediately, so prepare-resume/start could not actually give the repaired
    runner a turn. Remove only the terminal failure markers and the failed
    repair tail; durable evidence, obligations and coverage remain intact.
    """

    if state.terminal_status not in {"failed", "contract_repair_exhausted"}:
        return False
    failure_signature = str(
        state.budget.get("model_contract_failure_signature")
        or state.budget.get("failure_reason")
        or "host_target_loop_failed"
    )
    transcript = list(state.transcript)

    def _is_contract_repair(message: Mapping[str, Any]) -> bool:
        if str(message.get("role") or "") != "user":
            return False
        try:
            content = json.loads(str(message.get("content") or "{}"))
        except (TypeError, ValueError):
            return False
        return (
            isinstance(content, Mapping)
            and str(content.get("kind") or "") == "host_target_contract_repair"
        )

    # Compaction can remove the failed assistant decision while retaining the
    # repair instructions that followed it.  Keeping those instructions made an
    # explicit resume replay the same dead loop with no new model call.  Strip
    # the complete repair tail first, then remove the failed decision if it is
    # still present.
    while transcript and _is_contract_repair(transcript[-1]):
        transcript.pop()
    failed_turn_index: int | None = None
    for index in range(len(transcript) - 1, -1, -1):
        message = transcript[index]
        if str(message.get("role") or "") != "assistant":
            continue
        try:
            content = json.loads(str(message.get("content") or "{}"))
        except (TypeError, ValueError):
            continue
        if isinstance(content, Mapping) and str(content.get("decision") or "") == "record_state":
            failed_turn_index = index
            break
    state.transcript = (
        transcript[:failed_turn_index]
        if failed_turn_index is not None
        else transcript
    )
    state.terminal_status = ""
    state.loop_condition = ""
    state.pending_tool_calls = []
    state.pending_gate = {}
    for key in (
        "failure_reason",
        "terminal_reason",
        "exhausted_reason",
        "model_contract_failure_signature",
        "contract_repair_without_tools",
        "contract_repair_cycles_without_ledger_progress",
        "contract_repair_ledger_fingerprint",
        "semantic_duplicate_submit_signature",
        "semantic_duplicate_submit_count",
        "semantic_duplicate_breaker_tripped",
        "semantic_duplicate_breaker_turn",
        "claim_repair_active",
        "claim_repair_obligation_ids",
    ):
        state.budget.pop(key, None)
    state.budget["model_contract_failures"] = 0
    state.budget["consecutive_model_contract_failures"] = 0
    state.budget["resume_count"] = _non_negative_int(state.budget.get("resume_count")) + 1
    unreviewed = unreviewed_applicability_units(state)[:10]
    unvisited = unvisited_surface_endpoints(state)[:10]
    state.transcript.append(
        {
            "role": "user",
            "content": json.dumps(
                {
                    "kind": "host_target_resumed_after_contract_failure",
                    "failed_signature": failure_signature,
                    "instruction": (
                        "The prior failed repair turn was removed. Continue from the durable state. "
                        "Emit at most 10 actual coverage records and never emit count-only summary fields."
                    ),
                    "unreviewed_input_units": unreviewed,
                    "unvisited_endpoints": unvisited,
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        }
    )
    return True


def _merge_target_observations(
    state: HostTargetLoopState,
    result: Mapping[str, Any],
) -> None:
    """Project one tool result into the durable typed target state.

    The transcript is the model's exact conversation, but it is compactable.
    Durable observations therefore also live in ``target_state`` with canonical
    evidence identity and bounded summaries.  This is deliberately generic:
    it carries what the target produced without assigning a vulnerability class.
    """

    target_state = dict(state.target_state)
    observations = [
        dict(item)
        for item in target_state.get("observations") or ()
        if isinstance(item, Mapping)
    ]
    seen = {
        str(item.get("observation_id") or "")
        for item in observations
        if str(item.get("observation_id") or "")
    }
    arguments = (
        result.get("request_arguments")
        if isinstance(result.get("request_arguments"), Mapping)
        else {}
    )
    records = [
        dict(item)
        for item in result.get("evidence_records") or ()
        if isinstance(item, Mapping)
    ]
    if not records:
        records = [
            {
                "evidence_id": str(
                    result.get("envelope_id")
                    or result.get("call_id")
                    or ""
                ).strip(),
                "summary": (
                    tool_result_summary(result, limit=800)
                    or result.get("error")
                    or result.get("status")
                    or ""
                ),
            }
        ]
    added = 0
    for record in records:
        observation_id = str(
            record.get("evidence_id") or record.get("id") or ""
        ).strip()
        if not observation_id:
            observation_id = str(
                result.get("envelope_id")
                or result.get("call_id")
                or ""
            ).strip()
        if not observation_id or observation_id in seen:
            continue
        target_binding = (
            record.get("target_binding")
            if isinstance(record.get("target_binding"), Mapping)
            else {}
        )
        target = (
            record.get("target")
            or target_binding.get("url")
            or target_binding.get("host")
            or target_binding.get("ip")
            or arguments.get("url")
            or ""
        )
        facts = record.get("key_facts")
        if not isinstance(facts, (list, tuple)):
            facts = ()
        summary = (
            record.get("summary")
            or record.get("result_preview")
            or record.get("text_preview")
            or tool_result_summary(result, limit=800)
            or result.get("error")
            or result.get("status")
            or ""
        )
        observations.append(
            {
                "observation_id": observation_id,
                "tool_id": str(result.get("tool_id") or ""),
                "status": str(result.get("status") or ""),
                "turn_index": int(result.get("turn_index") or state.turn_index),
                "target": str(target),
                "method": str(record.get("method") or arguments.get("method") or ""),
                "url": str(
                    record.get("url")
                    or arguments.get("url")
                    or target_binding.get("url")
                    or ""
                ),
                "summary": _bounded_text(redact_secrets(summary), limit=800),
                "key_facts": [
                    _bounded_text(redact_secrets(item), limit=400)
                    for item in facts[:8]
                ],
                "artifact_uri": str(record.get("artifact_uri") or ""),
                "artifact_hash": str(record.get("artifact_hash") or ""),
                "observed_at": str(record.get("observed_at") or ""),
            }
        )
        seen.add(observation_id)
        added += 1
    target_state["observations"] = observations[-_MAX_TARGET_OBSERVATIONS:]
    if added:
        target_state["observation_count"] = (
            int(target_state.get("observation_count") or 0) + added
        )
    state.target_state = target_state


def _is_target_observation_result(result: Mapping[str, Any]) -> bool:
    """Whether a tool result observed the target rather than loaded guidance.

    Skill/knowledge/tool catalogs and resource wrappers are methodology or
    provenance.  URLs inside their prose are examples, not target endpoints.
    """

    tool_id = str(result.get("tool_id") or "").strip()
    if not tool_id or tool_id in _NON_TARGET_OBSERVATION_TOOLS:
        return False
    if tool_id.startswith(("agent_", "external_mcp:")):
        return False
    return True


def _artifact_uri_aliases(uri: str) -> set[str]:
    """Every equivalent spelling of one artifact resource reference."""

    normalized = str(uri or "").strip().replace("\\", "/")
    if not normalized:
        return set()
    aliases = {normalized, normalized.lstrip("/")}
    if normalized.startswith(_ARTIFACT_RESOURCE_PREFIX):
        relative = normalized[len(_ARTIFACT_RESOURCE_PREFIX):].lstrip("/")
        aliases.update(
            {
                relative,
                f"/{relative}",
                f"artifacts/{relative}",
            }
        )
    else:
        relative = normalized.lstrip("/")
        aliases.add(f"{_ARTIFACT_RESOURCE_PREFIX}{relative}")
    return {item for item in aliases if item}


def _evidence_uri_id(uri: str) -> str:
    """The evidence id named by ``netsec://evidence/<id>``, if any."""

    normalized = str(uri or "").strip()
    if not normalized.startswith(_EVIDENCE_RESOURCE_PREFIX):
        return ""
    return normalized[len(_EVIDENCE_RESOURCE_PREFIX):].strip("/")


def _normalize_hypothesis_update(
    existing: Mapping[str, Any],
    row: Mapping[str, Any],
    *,
    index: int,
    objective_scope: Mapping[str, Any],
) -> dict[str, Any]:
    """Normalize one model-authored hypothesis before it opens proof work."""

    merged = {
        **dict(existing),
        **dict(row),
    }
    hypothesis_id = str(
        row.get("id")
        or row.get("hypothesis_id")
        or existing.get("id")
        or ""
    ).strip()
    claim = str(
        row.get("claim")
        or row.get("description")
        or row.get("summary")
        or existing.get("claim")
        or ""
    ).strip()
    claim_class = str(
        row.get("claim_class")
        or row.get("class")
        or row.get("category")
        or existing.get("claim_class")
        or existing.get("class")
        or existing.get("category")
        or ""
    ).strip()
    if not claim_class and str(
        row.get("effect_kind") or existing.get("effect_kind") or ""
    ).strip():
        claim_class = "custom_" + str(
            row.get("effect_kind") or existing.get("effect_kind")
        ).strip().lower()
    target = str(
        row.get("target")
        or row.get("endpoint")
        or row.get("url")
        or existing.get("target")
        or ""
    ).strip()
    if not hypothesis_id and claim and claim_class and target:
        hypothesis_id = "hyp:" + hashlib.sha256(
            "\x1f".join(
                (
                    canonical_class_name(claim_class),
                    _canonical_endpoint(target) or target,
                    claim.casefold(),
                )
            ).encode("utf-8")
        ).hexdigest()[:16]
    missing = [
        field
        for field, value in (
            ("id", hypothesis_id),
            ("claim", claim),
            ("claim_class", claim_class),
            ("target", target),
        )
        if not value
    ]
    if missing:
        raise ValueError(
            "hypothesis_update_missing_field:"
            f"{index}:{','.join(missing)}"
        )
    claim_token = canonical_class_name(claim_class)
    excluded_tokens = {
        canonical_class_name(item)
        for item in objective_scope.get("excluded_categories") or ()
        if str(item).strip()
    }
    allowed_tokens = {
        canonical_class_name(item)
        for item in objective_scope.get("execution_categories") or ()
        if str(item).strip()
    }
    non_claim_tokens = {
        canonical_class_name(item)
        for item in objective_scope.get("non_claim_classes") or ()
        if str(item).strip()
    } or {
        "candidate",
        "coverage",
        "observation",
        "surface",
        "target_context",
        "target_review",
    }
    if claim_token in non_claim_tokens:
        raise ValueError(
            "hypothesis_update_uses_surface_class:"
            f"{index}:{claim_class}"
        )
    if claim_token in excluded_tokens:
        raise ValueError(
            "hypothesis_update_out_of_scope:"
            f"{index}:{claim_class}:excluded"
        )
    if allowed_tokens and claim_token not in allowed_tokens:
        raise ValueError(
            "hypothesis_update_out_of_scope:"
            f"{index}:{claim_class}:not_in_execution_categories"
        )
    merged.update(
        {
            "id": hypothesis_id,
            "claim": claim,
            "claim_class": claim_class,
            "claim_kind": str(
                row.get("claim_kind")
                or existing.get("claim_kind")
                or "finding"
            ).strip(),
            "target": target,
            "status": str(
                row.get("status")
                or existing.get("status")
                or "testing"
            ).strip().lower(),
            "effect_kind": effect_kind_for_claim(
                {
                    "claim_class": claim_class,
                    "effect_kind": row.get("effect_kind")
                    or existing.get("effect_kind"),
                }
            ),
        }
    )
    for key in (
        "evidence_refs",
        "evidence_criteria",
        "falsification_criteria",
        "why",
    ):
        merged[key] = _string_values(merged.get(key))
    for key in ("required_evidence_kinds", "one_of_evidence_kinds"):
        values = _string_values(merged.get(key))
        if values:
            merged[key] = values
        else:
            merged.pop(key, None)
    evidence_shape = _bounded_text(
        merged.get("evidence_shape") or "",
        limit=500,
    )
    if evidence_shape:
        merged["evidence_shape"] = evidence_shape
    else:
        merged.pop("evidence_shape", None)
    return merged


def _upload_request_descriptor(
    arguments: Mapping[str, Any],
) -> tuple[str, str, str, str] | None:
    for candidate in (
        arguments.get("change"),
        arguments,
    ):
        if not isinstance(candidate, Mapping):
            continue
        file_value = candidate.get("multipart_file")
        if not isinstance(file_value, Mapping):
            continue
        url = str(candidate.get("url") or candidate.get("target") or "").strip()
        filename = str(file_value.get("filename") or "").strip()
        parameter = str(file_value.get("name") or "file").strip()
        if not url or not filename:
            continue
        method = str(candidate.get("method") or "POST").strip().upper()
        return url, method, parameter, filename
    return None


def _upload_readback_names_artifact(
    request: Mapping[str, Any],
    descriptor: tuple[str, str, str, str] | None,
) -> bool:
    """Whether a readback URL names the exact uploaded artifact."""

    if descriptor is None:
        return False
    filename = str(descriptor[3] or "").strip()
    url = str(request.get("url") or request.get("target") or "").strip()
    if not filename or not url:
        return False
    path = unquote(urlparse(url).path).rstrip("/")
    return path.rsplit("/", 1)[-1].casefold() == filename.casefold()


def _upload_artifact_probe_endpoint(arguments: Mapping[str, Any]) -> str:
    """Derive the exact uploaded child URL from a workflow's observed readback."""

    descriptor = _upload_request_descriptor(arguments)
    if descriptor is None:
        return ""
    filename = descriptor[3].strip()
    if not filename:
        return ""
    for key in ("post_change_readback", "readback", "rollback"):
        request = arguments.get(key)
        if not isinstance(request, Mapping):
            continue
        raw_url = str(request.get("url") or request.get("target") or "").strip()
        parsed = urlparse(raw_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            continue
        if _upload_readback_names_artifact(request, descriptor):
            return _canonical_endpoint(raw_url)
        path = parsed.path or "/"
        if not path.endswith("/"):
            path = path.rsplit("/", 1)[0] + "/"
        return _canonical_endpoint(
            urlunsplit((parsed.scheme, parsed.netloc, path + filename, "", ""))
        )
    return ""


def _workflow_cleanup_verified(payload: Mapping[str, Any]) -> bool:
    """Whether a transaction carries semantic rollback/readback proof."""

    stated = bool(
        payload.get("rollback_verified")
        or payload.get("restoration_verified")
        or payload.get("cleanup_verified")
    )
    if not stated:
        return False
    # A successful write is not evidence that its compensating action restored
    # the target. R134's upload workflow returned "rolled back" but left the
    # probe file in the web root because the upload path had no baseline or
    # independent post-rollback absence readback. Never infer restoration from
    # the rollback response alone.
    if bool(payload.get("change_verified")):
        if payload.get("restored_to_baseline") is not True:
            return False
        if not isinstance(payload.get("baseline"), Mapping):
            return False
        if not isinstance(payload.get("readback"), Mapping):
            return False
    if payload.get("readback_verified") is not True:
        return False
    if (
        payload.get("baseline") is not None
        and payload.get("restored_to_baseline") is not True
    ):
        return False
    if "baseline_transport_status" in payload and payload.get(
        "baseline_transport_status"
    ) and not bool(payload.get("baseline_verified")):
        return False
    assertions = payload.get("assertions")
    if not isinstance(assertions, Mapping):
        return bool(
            payload.get("readback_semantic_assertion_present")
            and payload.get("readback_verified", False)
        )

    def content_assertion(phase: str) -> bool:
        row = assertions.get(phase)
        if not isinstance(row, Mapping):
            return False
        # Trust the actual assertion data, not a self-reported boolean that a
        # malformed workflow could set to True alongside an empty assertion set.
        return bool(
            row.get("assert_contains") or row.get("assert_not_contains")
        )

    return bool(
        # A bodyless DELETE/204 is allowed; independent readback carries the
        # semantic cleanup proof.
        content_assertion("readback")
        and payload.get("readback_verified", False)
    )


def _request_input_parameter(arguments: Mapping[str, Any]) -> str:
    """Return the first attacker-controlled parameter in a compact request."""

    url = str(arguments.get("url") or arguments.get("target") or "").strip()
    query = parse_qs(urlparse(url).query)
    for name in query:
        if name.casefold() not in {"submit", "token", "csrf_token"}:
            return name
    body = arguments.get("body")
    if isinstance(body, str) and "=" in body:
        parsed = parse_qs(body, keep_blank_values=True)
        for name in parsed:
            if name.casefold() not in {"submit", "token", "csrf_token"}:
                return name
    if isinstance(body, Mapping):
        for name in body:
            if str(name).casefold() not in {"submit", "token", "csrf_token"}:
                return str(name)
    fields = arguments.get("multipart_fields")
    if isinstance(fields, Mapping):
        for name in fields:
            return str(name)
    multipart_file = arguments.get("multipart_file")
    if isinstance(multipart_file, Mapping):
        return str(multipart_file.get("name") or "file")
    change = arguments.get("change")
    if isinstance(change, Mapping):
        return _request_input_parameter(change)
    return ""


_CREDENTIAL_USER_FIELDS = frozenset({"username", "user", "login", "email", "account"})
_CREDENTIAL_SECRET_FIELDS = frozenset({"password", "pass", "pwd", "passwd", "passcode"})
_LOGIN_SUCCESS_MARKER = re.compile(
    r"welcome to the password protected area|successfully logged in|"
    r"login successful|authentication succeeded|welcome back",
    re.IGNORECASE,
)


def _credential_success_field(
    arguments: Mapping[str, Any],
    text: str,
) -> str:
    """Recognize an explicit target success response for credential-bearing input."""

    if not _LOGIN_SUCCESS_MARKER.search(text):
        return ""
    candidates: list[Mapping[str, Any]] = []
    url = str(arguments.get("url") or arguments.get("target") or "").strip()
    query = parse_qs(urlparse(url).query, keep_blank_values=True)
    if query:
        candidates.append({str(key): values[0] if values else "" for key, values in query.items()})
    body = arguments.get("body")
    if isinstance(body, str) and "=" in body:
        parsed = parse_qs(body, keep_blank_values=True)
        candidates.append({str(key): values[0] if values else "" for key, values in parsed.items()})
    elif isinstance(body, Mapping):
        candidates.append(body)
    fields = arguments.get("fields")
    if isinstance(fields, Mapping):
        candidates.append(fields)
    for values in candidates:
        names = {str(key).casefold(): str(key) for key in values}
        username_field = next(
            (names[key] for key in _CREDENTIAL_USER_FIELDS if key in names),
            "",
        )
        secret_field = next(
            (names[key] for key in _CREDENTIAL_SECRET_FIELDS if key in names),
            "",
        )
        if username_field and secret_field and str(values.get(secret_field) or "").strip():
            return username_field
    return ""


def _csp_script_sources(text: str) -> list[str]:
    """Extract the observed script-src allowlist without choosing a bypass."""

    for match in re.finditer(
        r"(?im)^\s*content-security-policy\s*:\s*([^\r\n]+)",
        str(text or ""),
    ):
        policy = match.group(1)
        script_match = re.search(
            r"(?:^|;)\s*script-src\s+([^;]+)",
            policy,
            re.IGNORECASE,
        )
        if not script_match:
            continue
        sources = list(
            dict.fromkeys(
                token.strip().strip("\"'")
                for token in script_match.group(1).split()
                if token.strip()
            )
        )
        if sources:
            return sources[:16]
    return []


def _sensitive_surface_exposure(
    *,
    url: str,
    method: str,
    summary: str,
    payload: Mapping[str, Any],
) -> tuple[str, str, str] | None:
    """Promote a configured/diagnostic HTTP surface only when its body proves it.

    Reaching a sensitive-looking URL is not a finding. The promotion requires
    response content that materially exposes deployment state, source/config
    bytes, directory inventory or runtime diagnostics. The Judge still decides
    the sensitivity and final verdict.
    """

    path = unquote(urlparse(str(url or "")).path).casefold()
    body = "\n".join(
        (
            str(summary or ""),
            json.dumps(payload, ensure_ascii=False, default=str)[:20_000],
        )
    ).casefold()
    if not path or not body:
        return None
    if re.search(r"<title>\s*index of|directory listing for", body) and method == "GET":
        return (
            "info_disclosure",
            "directory-listing",
            "The target returned an autoindex/directory listing that can disclose stored files and application structure.",
        )
    if "ref: refs/heads/" in body or (path.endswith("/.git/head") and body.strip()):
        return (
            "info_disclosure",
            "repository-metadata-exposure",
            "The target returned repository metadata that can disclose source-control state and reachable branches.",
        )
    setup_title = bool(
        re.search(r"<title>[^<]*(?:setup|installer|installation)[^<]*</title>", body)
    )
    setup_form = "<form" in body and not re.search(
        r"type\s*=\s*['\"]?password\b",
        body,
    )
    if method == "GET" and setup_title and setup_form:
        # Product names and button labels are not a general detector. The
        # durable structural signal is a setup/installer document with a
        # non-login state-changing form, regardless of the product's wording.
        return (
            "info_disclosure",
            "setup-surface-exposure",
            "An installation/setup document exposes a non-login state-changing form outside the application session workflow.",
        )
    if any(token in path for token in ("/setup", "/install", "/installer")) and method == "GET":
        if any(
            token in body
            for token in (
                "database setup",
                "setup check",
                "reinstall",
                "installation",
                "configuration file",
            )
        ):
            return (
                "info_disclosure",
                "setup-surface-exposure",
                "An installation/setup surface returned operational setup or database configuration context without requiring an application session.",
            )
    diagnostic_markers = sum(
        marker in body
        for marker in (
            "phpinfo()",
            "php version",
            "server api",
            "configuration file",
            "php license",
        )
    )
    if method == "GET" and (
        re.search(r"<title>[^<]*phpinfo[^<]*</title>", body)
        or diagnostic_markers >= 3
    ):
        return (
            "info_disclosure",
            "diagnostic-surface-exposure",
            "A diagnostic surface returned runtime/deployment details that are not ordinary public application content.",
        )
    if any(token in path for token in ("/phpinfo", "/server-status", "/actuator", "/metrics", "/debug")):
        if any(
            token in body
            for token in (
                "php version",
                "server api",
                "server version",
                "total accesses",
                '"status":"up"',
                "# help",
                "runtime metrics",
                "debug information",
            )
        ):
            return (
                "info_disclosure",
                "diagnostic-surface-exposure",
                "A diagnostic or metrics surface returned runtime/deployment details that are not ordinary public application content.",
            )
    callback_values = [
        value
        for name, values in parse_qs(
            urlparse(str(url or "")).query,
            keep_blank_values=True,
        ).items()
        if name.casefold() in {"callback", "callbacks", "cb", "jsonp"}
        for value in values
        if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{0,63}", value)
    ]
    if method == "GET" and callback_values and any(
        re.search(
            rf"(?m)^\s*{re.escape(callback)}\s*\(",
            body,
            re.IGNORECASE,
        )
        for callback in callback_values
    ):
        return (
            "xss",
            "script-callback-surface",
            "The target returned a same-origin script response whose JSONP callback is attacker-selectable; browser execution at a consumer sink must still be demonstrated.",
        )
    source_like_path = any(
        token in path
        for token in (".bak", ".dist", ".old", ".orig", ".save", ".swp", ".inc", "/config", "/source")
    )
    source_like_body = any(
        token in body
        for token in (
            "<?php",
            "db_password",
            "db_user",
            "database_host",
            "secret_key",
            "private key",
            "root:x:0:0:",
        )
    )
    if source_like_path and source_like_body:
        claim_class = "exposed_config" if "/config" in path or ".inc" in path else "info_disclosure"
        return (
            claim_class,
            "source-or-config-exposure",
            "The target returned source/configuration bytes that expose implementation or deployment secrets.",
        )
    return None


def _sensitive_surface_observations(
    arguments: Mapping[str, Any],
    payload: Mapping[str, Any],
    summary: str,
) -> list[dict[str, Any]]:
    """Evaluate direct and transactional requests with their own HTTP semantics."""

    candidates: list[tuple[str, str, Mapping[str, Any], Mapping[str, Any]]] = []
    outer_url = str(
        arguments.get("url")
        or arguments.get("target")
        or arguments.get("endpoint")
        or ""
    ).strip()
    if outer_url:
        candidates.append(
            (
                outer_url,
                str(arguments.get("method") or "GET").strip().upper(),
                payload,
                arguments,
            )
        )
    for phase in (
        "baseline",
        "change",
        "post_change_readback",
        "rollback",
        "readback",
    ):
        request = arguments.get(phase)
        snapshot = payload.get(phase)
        if not isinstance(request, Mapping) and not isinstance(snapshot, Mapping):
            continue
        request = request if isinstance(request, Mapping) else {}
        snapshot = snapshot if isinstance(snapshot, Mapping) else {}
        url = str(request.get("url") or snapshot.get("url") or "").strip()
        if not url:
            continue
        candidates.append(
            (
                url,
                str(
                    request.get("method")
                    or snapshot.get("method")
                    or "GET"
                ).strip().upper(),
                snapshot,
                request,
            )
        )
    observations: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for url, method, response, request in candidates:
        response_summary = (
            json.dumps(response, ensure_ascii=False, default=str)[:20_000]
            if response is not payload
            else summary
        )
        detected = _sensitive_surface_exposure(
            url=url,
            method=method,
            summary=response_summary,
            payload=response,
        )
        if not detected:
            continue
        claim_class, signal, description = detected
        identity = (_canonical_endpoint(url), method, signal)
        if identity in seen:
            continue
        seen.add(identity)
        observations.append(
            {
                "target": _canonical_endpoint(url),
                "method": method,
                "claim_class": claim_class,
                "signal": signal,
                "summary": description,
                "request_arguments": dict(request),
            }
        )
    return observations


def _artifact_source_target(state: HostTargetLoopState, uri: Any) -> str:
    """Resolve a resource-read artifact back to the target that produced it."""

    wanted = str(uri or "").strip()
    if not wanted:
        return ""

    def _matches(artifacts: Any) -> bool:
        if not isinstance(artifacts, Mapping):
            return False
        return any(
            str(value or "").strip() == wanted
            or wanted.endswith(str(value or "").strip())
            or str(value or "").strip().endswith(wanted)
            for value in artifacts.values()
            if str(value or "").strip()
        )

    for prior in reversed(state.recent_results):
        if not isinstance(prior, Mapping) or not _matches(prior.get("artifact_refs")):
            continue
        arguments = prior.get("request_arguments")
        if isinstance(arguments, Mapping):
            target = str(arguments.get("url") or arguments.get("target") or "").strip()
            if target:
                return target
    wanted_evidence_id = _evidence_uri_id(wanted)
    for evidence_id, record in (state.evidence_index or {}).items():
        if not isinstance(record, Mapping):
            continue
        if not (
            (wanted_evidence_id and str(evidence_id) == wanted_evidence_id)
            or _matches({"artifact_uri": record.get("artifact_uri")})
            or wanted.endswith(str(evidence_id))
        ):
            continue
        binding = record.get("target_binding")
        if isinstance(binding, Mapping):
            target = str(
                binding.get("url")
                or binding.get("target")
                or binding.get("endpoint")
                or binding.get("host")
                or binding.get("ip")
                or ""
            ).strip()
            if target:
                return target
    for fact in reversed(state.evidence_facts):
        if isinstance(fact, Mapping) and _matches(fact.get("artifact_refs")):
            return str(fact.get("target") or "").strip()
    return ""


def _intruder_has_bound_differential(payload: Mapping[str, Any]) -> bool:
    """Accept intruder output only when the control comparison is defensible."""

    explicit_ready = payload.get("evidence_ready")
    if explicit_ready is not None:
        # Current intruder receipts evaluate this explicitly. A result where
        # every payload matches, or where no semantic flag exists, is transport
        # success but not a validity oracle.
        return bool(explicit_ready)
    rows = payload.get("matched_preview")
    for row in rows if isinstance(rows, (list, tuple)) else ():
        if not isinstance(row, Mapping):
            continue
        flags = {
            str(flag).strip().lower()
            for flag in (row.get("match_flags") or ())
            if str(flag).strip()
        }
        # A status code or raw length alone is weak scanner noise.  Require a
        # control-vs-payload relation that the tool actually evaluated
        # semantically: regex hit, timing delta, or full boolean differential.
        if flags.intersection({"regex", "time", "boolean_diff"}):
            return True
    return False


def _browser_execution_signal(payload: Mapping[str, Any]) -> bool:
    """Return true for page execution or a satisfied marker assertion.

    Stored XSS is normally proven in two calls: one writes a target-bound marker,
    then ``browser_verify`` opens the page without putting markup in its own URL.
    The browser tool reports ``execution_observed=True`` and records the
    satisfied assertion (for example ``document.title === '<marker>'``). The
    previous helper ignored that contract and only accepted dialogs/errors or
    markup present in the verification URL, which made stored-XSS claims fail
    their proof lane even after Chromium observed the effect.
    """

    dialogs = payload.get("dialogs")
    for row in dialogs if isinstance(dialogs, (list, tuple)) else ():
        if not isinstance(row, Mapping) or str(row.get("type") or "") not in {
            "alert",
            "confirm",
            "prompt",
        }:
            continue
        trigger = str(row.get("trigger") or "").strip().lower()
        if trigger not in {"page_load", "settle", "evaluate"}:
            return True
    page_errors = payload.get("page_errors")
    for row in page_errors if isinstance(page_errors, (list, tuple)) else ():
        if not isinstance(row, Mapping):
            continue
        trigger = str(row.get("trigger") or "").strip().lower()
        if trigger and trigger not in {"page_load", "settle", "evaluate"}:
            return True
    assertions = payload.get("execution_assertions")
    for row in assertions if isinstance(assertions, (list, tuple)) else ():
        if not isinstance(row, Mapping) or row.get("satisfied") is False:
            continue
        expression = unquote(
            str(row.get("script") or row.get("expression") or "")
        )
        # Absence assertions are cleanup checks, not XSS proof.
        if re.search(
            r"!==|!=|!\s*(?:includes|contains|match|test|find|some)\b",
            expression,
            re.I,
        ):
            continue
        if re.search(
            r"\b(?:document\.(?:title|cookie)|window\.|location\.|"
            r"innerHTML|innerText|textContent)\b[\s\S]{0,200}"
            r"(['\"])(?P<marker>[^'\"]{4,})\1",
            expression,
            re.I,
        ):
            return True
        # Marker assertions commonly use a page/window flag and a numeric or
        # boolean sentinel instead of a quoted title (``window.__xss===7``).
        # These are still target-execution assertions: the expression only
        # passes when target code executed the marker. Restrict this form to
        # explicit probe/marker names so arbitrary truthy page state cannot be
        # mistaken for XSS evidence.
        if re.search(
            r"\b(?:window|globalThis)\.(?P<name>__[A-Za-z_$][\w$]*|"
            r"[A-Za-z_$][\w$]*(?:probe|marker|xss|poc|canary)[\w$]*)"
            r"\s*===?\s*(?:-?\d+(?:\.\d+)?|true|false)\b",
            expression,
            re.I,
        ):
            return True
    return False


def _reconcile_terminal_hypothesis_status(
    state: HostTargetLoopState,
    obligation: Mapping[str, Any],
    *,
    status: str,
) -> None:
    """Close sparse earlier hypotheses when their exact claim is terminal."""

    terminal_status = str(status or "").strip().lower()
    if terminal_status not in {
        "accepted",
        "refuted",
        "inconclusive",
        "not_attempted",
        "closed",
    }:
        return
    obligation_class = canonical_class_name(obligation.get("claim_class"))
    obligation_target = _canonical_endpoint(obligation.get("target"))
    obligation_method = str(obligation.get("method") or "").strip().upper()
    obligation_parameter = _semantic_parameter_key(
        obligation.get("parameter") or obligation.get("param")
    )
    if not obligation_class or not obligation_target:
        return
    reconciled_hypothesis_ids: set[str] = set()
    source_hypothesis_id = str(
        obligation.get("source_hypothesis_id") or ""
    ).strip()
    obligation_claim = dict(obligation)
    if not str(obligation_claim.get("claim") or "").strip() and source_hypothesis_id:
        source_hypothesis = next(
            (
                row
                for row in state.hypotheses
                if isinstance(row, Mapping)
                and str(row.get("id") or "").strip() == source_hypothesis_id
            ),
            {},
        )
        if isinstance(source_hypothesis, Mapping):
            obligation_claim["claim"] = str(
                source_hypothesis.get("claim") or ""
            ).strip()
    for hypothesis in state.hypotheses:
        if not isinstance(hypothesis, dict):
            continue
        if str(hypothesis.get("status") or "hypothesis").strip().lower() in {
            "accepted",
            "refuted",
            "inconclusive",
            "not_attempted",
            "closed",
        }:
            continue
        if canonical_class_name(
            hypothesis.get("claim_class") or hypothesis.get("class")
        ) != obligation_class:
            continue
        if _canonical_endpoint(hypothesis.get("target")) != obligation_target:
            continue
        hypothesis_method = str(hypothesis.get("method") or "").strip().upper()
        if obligation_method and hypothesis_method and obligation_method != hypothesis_method:
            continue
        hypothesis_parameter = _semantic_parameter_key(
            hypothesis.get("parameter") or hypothesis.get("param")
        )
        if (
            obligation_parameter
            and hypothesis_parameter
            and obligation_parameter != hypothesis_parameter
        ):
            continue
        # Same surface identity is not the same proposition. A genuinely
        # narrower revision must remain model-open after its broader parent is
        # judged; only close sparse restatements of the exact terminal claim.
        if (
            str(obligation_claim.get("claim") or "").strip()
            and not _hypothesis_claims_are_rephrasing(hypothesis, obligation_claim)
        ):
            continue
        hypothesis["status"] = terminal_status
        hypothesis["matched_terminal_obligation_id"] = str(
            obligation.get("id") or ""
        )
        reconciled_hypothesis_ids.add(
            str(hypothesis.get("id") or "").strip()
        )
        hypothesis["evidence_refs"] = list(
            dict.fromkeys(
                (
                    *_string_values(hypothesis.get("evidence_refs")),
                    *_string_values(obligation.get("evidence_refs")),
                )
            )
        )

    # A model can materialize the same surface under a second hypothesis id in
    # the same turn. Once one identity becomes terminal, every still-open
    # obligation sourced from that identity is an alias, not new proof work.
    # Leaving such aliases ready was the R111 cause of accepted work being
    # resubmitted and then moved backwards to needs_evidence.
    if not reconciled_hypothesis_ids:
        return
    terminal_obligation_id = str(obligation.get("id") or "").strip()
    for obligation_id, candidate in tuple(state.obligations.items()):
        if obligation_id == terminal_obligation_id or not isinstance(candidate, dict):
            continue
        candidate_status = str(candidate.get("status") or "").strip().lower()
        if (
            candidate_status in _JUDGE_ONLY_OBLIGATION_STATUSES
            and not bool(candidate.get("retry_open"))
        ):
            continue
        candidate_sources = {
            str(candidate.get("source_hypothesis_id") or "").strip(),
            *_string_values(candidate.get("source_hypothesis_aliases")),
        } - {""}
        if not reconciled_hypothesis_ids.intersection(candidate_sources):
            continue
        state.obligations[obligation_id] = {
            **candidate,
            "status": "not_attempted",
            "retry_open": False,
            "duplicate_of": terminal_obligation_id,
            "decided_by": "terminal_identity_reconciler",
            "reason": (
                "Semantic alias of terminal hypothesis work "
                f"{terminal_obligation_id}; no independent proof remains."
            ),
            "evidence_refs": list(
                dict.fromkeys(
                    (
                        *_string_values(candidate.get("evidence_refs")),
                        *_string_values(obligation.get("evidence_refs")),
                    )
                )
            )[-24:],
        }
        state.memory.append(
            {
                "kind": "terminal_hypothesis_alias_closed",
                "duplicate_obligation_id": obligation_id,
                "canonical_obligation_id": terminal_obligation_id,
            }
        )


def _terminal_source_verdict_alias(
    state: HostTargetLoopState,
    source_hypothesis_id: str,
    *,
    obligation_id: str,
    incoming_status: str = "",
) -> str:
    """Return the canonical terminal obligation for an aliased submission."""

    source_id = str(source_hypothesis_id or "").strip()
    if not source_id:
        return ""
    hypothesis = next(
        (
            row
            for row in state.hypotheses
            if isinstance(row, Mapping)
            and str(row.get("id") or "").strip() == source_id
        ),
        None,
    )
    if not isinstance(hypothesis, Mapping):
        return ""
    status = str(hypothesis.get("status") or "").strip().lower()
    if status not in {
        "accepted",
        "refuted",
        "inconclusive",
        "not_attempted",
        "closed",
    }:
        return ""
    explicit = str(
        hypothesis.get("matched_terminal_obligation_id") or ""
    ).strip()
    candidates = [
        candidate_id
        for candidate_id, row in state.obligations.items()
        if isinstance(row, Mapping)
        and str(row.get("status") or "").strip().lower() == status
        and not bool(row.get("retry_open"))
        and (
            candidate_id == explicit
            or str(row.get("source_hypothesis_id") or "").strip() == source_id
            or source_id
            in _string_values(row.get("source_hypothesis_aliases"))
        )
    ]
    canonical_id = explicit if explicit in candidates else (
        candidates[0] if candidates else ""
    )
    incoming = str(incoming_status or "").strip().lower()
    if not canonical_id:
        return ""
    if canonical_id != obligation_id or (incoming and incoming != status):
        return canonical_id
    return ""


def _apply_source_hypothesis_verdict(
    state: HostTargetLoopState,
    source_hypothesis_id: str,
    *,
    status: str,
) -> None:
    """Project a Judge verdict without reviving a terminal identity."""

    source_id = str(source_hypothesis_id or "").strip()
    incoming = str(status or "").strip().lower()
    if not source_id or not incoming:
        return
    for hypothesis in state.hypotheses:
        if not isinstance(hypothesis, dict):
            continue
        if str(hypothesis.get("id") or "").strip() != source_id:
            continue
        current = str(hypothesis.get("status") or "").strip().lower()
        if current in {
            "accepted",
            "refuted",
            "inconclusive",
            "not_attempted",
            "closed",
        }:
            if current != incoming:
                state.memory.append(
                    {
                        "kind": "terminal_hypothesis_status_preserved",
                        "hypothesis_id": source_id,
                        "canonical_status": current,
                        "discarded_status": incoming,
                    }
                )
            return
        hypothesis["status"] = incoming
        return


def _record_claim_revision_requirement(
    state: HostTargetLoopState,
    obligation: Mapping[str, Any],
    *,
    status: str,
    verdict: Mapping[str, Any],
) -> None:
    """Keep a refuted broad claim visible as a bounded narrow-revision task."""

    claim_kind = str(obligation.get("claim_kind") or "finding").strip().lower()
    claim_class = canonical_class_name(obligation.get("claim_class"))
    target = _canonical_endpoint(obligation.get("target"))
    method = str(obligation.get("method") or "").strip().upper()
    parameter = _semantic_parameter_key(
        obligation.get("parameter") or obligation.get("param")
    )
    evidence_refs = _string_values(
        verdict.get("evidence_refs")
        or verdict.get("evidence_ref")
        or obligation.get("evidence_refs")
    )
    base_key = hashlib.sha256(
        "\x1f".join((claim_class, target, method, parameter)).encode("utf-8")
    ).hexdigest()[:16]
    base_revision_obligation_id = f"obligation:claim-revision:{base_key}"
    base_revision = state.obligations.get(base_revision_obligation_id)
    base_status = (
        str(base_revision.get("status") or "").strip().lower()
        if isinstance(base_revision, Mapping)
        else ""
    )
    new_evidence_aliases = _evidence_reference_aliases(evidence_refs)
    prior_evidence_aliases = _evidence_reference_aliases(
        base_revision.get("evidence_refs") if isinstance(base_revision, Mapping) else ()
    )
    evidence_delta = new_evidence_aliases - prior_evidence_aliases
    key = base_key
    if (
        base_status in {"refuted", "inconclusive", "not_attempted"}
        and evidence_delta
    ):
        evidence_key = hashlib.sha256(
            "\x1f".join(sorted(new_evidence_aliases)).encode("utf-8")
        ).hexdigest()[:10]
        key = f"{base_key}-{evidence_key}"
    revision_id = f"claim-revision-{key}"
    revision_obligation_id = f"obligation:claim-revision:{key}"
    rows = [
        dict(row)
        for row in state.budget.get("claim_revision_opportunities") or ()
        if isinstance(row, Mapping)
    ]
    existing_revision = state.obligations.get(revision_obligation_id)
    existing_status = str(existing_revision.get("status") or "").strip().lower() if isinstance(
        existing_revision, Mapping
    ) else ""
    if (
        existing_status in _JUDGE_ONLY_OBLIGATION_STATUSES
        and not bool(existing_revision.get("retry_open"))
        and str(status or "").strip().lower() != "accepted"
    ):
        # Judge terminality is immutable. Repeated broad-claim feedback must not
        # recreate the same revision identity by rewriting pending into an
        # existing not_attempted/refuted row (R119 turn 72).
        state.budget["claim_revision_opportunities"] = [
            row
            for row in rows
            if str(row.get("revision_id") or "") != revision_id
        ][-8:]
        return
    if status == "accepted" and claim_class and target:
        accepted_method = method
        accepted_parameter = parameter
        matched_rows = [
            row
            for row in rows
            if (
                canonical_class_name(row.get("claim_class")) == claim_class
                and _canonical_endpoint(row.get("target")) == target
                and (
                    not str(row.get("method") or "").strip()
                    or not accepted_method
                    or str(row.get("method") or "").strip().upper()
                    == accepted_method
                )
                and (
                    not _semantic_parameter_key(row.get("parameter"))
                    or not accepted_parameter
                    or _semantic_parameter_key(row.get("parameter"))
                    == accepted_parameter
                )
            )
        ]
        rows = [
            row
            for row in rows
            if row not in matched_rows
        ]
        canonical_id = str(obligation.get("id") or "")
        for revision_row in matched_rows:
            pending_id = str(revision_row.get("obligation_id") or "")
            pending = state.obligations.get(pending_id)
            if not pending_id or pending_id == canonical_id or not isinstance(pending, Mapping):
                continue
            pending_status = str(pending.get("status") or "").strip().lower()
            if (
                pending_status in _TERMINAL_OBLIGATION_STATUSES
                and not bool(pending.get("retry_open"))
            ):
                state.memory.append(
                    {
                        "kind": "terminal_claim_revision_preserved",
                        "obligation_id": pending_id,
                        "status": pending_status,
                        "superseded_by": canonical_id,
                    }
                )
            else:
                state.obligations[pending_id] = {
                    **dict(pending),
                    "status": "not_attempted",
                    "retry_open": False,
                    "duplicate_of": canonical_id,
                    "reason": f"Revision superseded by accepted claim {canonical_id}.",
                }
        source_obligation_id = str(
            obligation.get("source_obligation_id") or ""
        ).strip()
        if source_obligation_id and source_obligation_id != canonical_id:
            source = state.obligations.get(source_obligation_id)
            if isinstance(source, Mapping):
                source_status = str(source.get("status") or "").strip().lower()
                if (
                    source_status in _TERMINAL_OBLIGATION_STATUSES
                    and not bool(source.get("retry_open"))
                ):
                    state.memory.append(
                        {
                            "kind": "terminal_claim_source_preserved",
                            "obligation_id": source_obligation_id,
                            "status": source_status,
                            "superseded_by": canonical_id,
                        }
                    )
                else:
                    state.obligations[source_obligation_id] = {
                        **dict(source),
                        "status": "not_attempted",
                        "retry_open": False,
                        "superseded_by": canonical_id,
                        "reason": (
                            "The independently accepted narrower revision supersedes "
                            "this overbroad claim; unsupported impact remains unproven."
                        ),
                    }
                source_hypothesis_id = str(
                    source.get("source_hypothesis_id") or ""
                ).strip()
                for hypothesis in state.hypotheses:
                    if not isinstance(hypothesis, dict):
                        continue
                    if (
                        str(hypothesis.get("id") or "").strip()
                        != source_hypothesis_id
                    ):
                        continue
                    if str(hypothesis.get("status") or "").strip().lower() in {
                        "accepted",
                        "refuted",
                        "inconclusive",
                        "not_attempted",
                        "closed",
                    }:
                        break
                    hypothesis["status"] = "not_attempted"
                    hypothesis["superseded_by"] = canonical_id
                    break
        state.budget["claim_revision_opportunities"] = rows[-8:]
        return
    if (
        str(status or "").strip().lower()
        not in {"needs_evidence", "refuted", "inconclusive"}
        or claim_kind != "finding"
        or not claim_class
        or not target
    ):
        return
    if not evidence_refs:
        return
    supported_core = str(verdict.get("supported_core") or "").strip()
    missing = _string_values(verdict.get("missing") or obligation.get("missing"))
    prior = next(
        (
            row
            for row in rows
            if str(row.get("revision_id") or "") == revision_id
        ),
        {},
    )
    if prior and _non_negative_int(prior.get("attempt_count")) >= 1:
        rows = [
            row
            for row in rows
            if str(row.get("revision_id") or "") != revision_id
        ]
        state.budget["claim_revision_opportunities"] = rows[-8:]
        limitations = [
            dict(row)
            for row in state.budget.get("claim_revision_limitations") or ()
            if isinstance(row, Mapping)
        ]
        limitations.append(
            {
                "revision_id": revision_id,
                "claim_class": claim_class,
                "target": target,
                "source_obligation_id": str(obligation.get("id") or ""),
                "supported_core": supported_core[:1200],
                "unproven": list(missing[:12]),
                "reason": (
                    "The original exact claim and one narrower revision both "
                    "failed Judge verification; retain truthful proof debt."
                ),
            }
        )
        state.budget["claim_revision_limitations"] = limitations[-8:]
        pending = state.obligations.get(revision_obligation_id)
        if isinstance(pending, Mapping):
            pending_status = str(pending.get("status") or "").strip().lower()
            if (
                pending_status in _TERMINAL_OBLIGATION_STATUSES
                and not bool(pending.get("retry_open"))
            ):
                state.memory.append(
                    {
                        "kind": "terminal_claim_revision_preserved",
                        "obligation_id": revision_obligation_id,
                        "status": pending_status,
                    }
                )
            else:
                state.obligations[revision_obligation_id] = {
                    **dict(pending),
                    "status": "not_attempted",
                    "retry_open": False,
                    "reason": (
                        "Original and narrower revision both failed Judge verification."
                    ),
                }
        source_obligation_id = str(
            prior.get("source_obligation_id") or ""
        ).strip()
        source = state.obligations.get(source_obligation_id)
        if isinstance(source, Mapping):
            source_status = str(source.get("status") or "").strip().lower()
            if (
                source_status in _TERMINAL_OBLIGATION_STATUSES
                and not bool(source.get("retry_open"))
            ):
                state.memory.append(
                    {
                        "kind": "terminal_claim_source_preserved",
                        "obligation_id": source_obligation_id,
                        "status": source_status,
                    }
                )
            else:
                state.obligations[source_obligation_id] = {
                    **dict(source),
                    "status": "not_attempted",
                    "retry_open": False,
                    "reason": (
                        "Original broad claim and one narrower revision both failed; "
                        "the unsupported proposition is explicitly unresolved."
                    ),
                }
        state.memory.append(
            {
                "kind": "claim_revision_attempt_exhausted",
                "claim_class": claim_class,
                "target": target,
            }
        )
        return
    attempt_count = min(
        2,
        _non_negative_int(prior.get("attempt_count")) + 1,
    )
    requirement = {
        "schema_version": "netsec.claim_revision_requirement/1",
        "revision_id": revision_id,
        "obligation_id": revision_obligation_id,
        "source_obligation_id": str(obligation.get("id") or ""),
        "judge_status": str(status or "").strip().lower(),
        "claim_class": claim_class,
        "target": target,
        "method": method,
        "parameter": str(
            obligation.get("parameter") or obligation.get("param") or ""
        ).strip(),
        "supported_core": supported_core[:1200],
        "missing": list(missing[:12]),
        "evidence_refs": list(evidence_refs[:24]),
        "attempt_count": attempt_count,
        "model_claim_text_required": True,
        "new_identity_required": True,
        "instruction": (
            "Use this revision obligation id with a new model-authored finding claim "
            "whose scope exactly matches the cited evidence. Treat missing as items "
            "to remove unless the evidence already contains them. If newer evidence "
            "proves a stronger effect than the prior revision, state that stronger "
            "supported effect; do not preserve an underclaimed limitation that the "
            "evidence contradicts."
            if attempt_count == 1
            else "This evidence set already failed once. Change the proof strategy "
            "or record the unresolved limitation; do not resubmit identical evidence."
        ),
    }
    rows = [
        row
        for row in rows
        if str(row.get("revision_id") or "") != requirement["revision_id"]
    ]
    rows.append(requirement)
    state.budget["claim_revision_opportunities"] = rows[-8:]
    state.obligations[revision_obligation_id] = {
        "id": revision_obligation_id,
        "claim_kind": "finding",
        "claim_class": claim_class,
        "effect_kind": effect_kind_for_claim(
            {
                "claim_class": claim_class,
                "effect_kind": obligation.get("effect_kind"),
            }
        ),
        "claim": "",
        "target": target,
        "method": method,
        "parameter": str(
            obligation.get("parameter") or obligation.get("param") or ""
        ).strip(),
        "status": "pending",
        "source_obligation_id": str(obligation.get("id") or ""),
        "revision_requirement_id": revision_id,
        "revision_required": True,
        "evidence_refs": list(evidence_refs[:24]),
        "supported_core": supported_core[:1200],
        "missing": list(missing[:12]),
        "reason": "Model must author a narrower exact claim from the cited evidence.",
    }


def _open_revision_from_terminal_resubmission(
    state: HostTargetLoopState,
    obligation: Mapping[str, Any],
    claim: Mapping[str, Any],
) -> tuple[str, dict[str, Any]] | None:
    """Route new evidence on a terminal claim to a fresh Judge-owned revision.

    A terminal obligation is immutable, but its evidence set is not the final
    evidence set the Agent may observe.  R128 proved a DOM-XSS obligation
    refuted, then recorded two later browser artifacts whose live alert dialogs
    contradicted the underclaim.  Re-submitting that stronger claim directly to
    the terminal obligation was correctly ignored, but no revision identity was
    opened, so the proof could never reach the Judge.
    """

    status = str(obligation.get("status") or "").strip().lower()
    if status not in {"refuted", "inconclusive", "not_attempted", "closed"}:
        return None
    claim_text = str(claim.get("claim") or claim.get("statement") or "").strip()
    claim_refs = _string_values(
        claim.get("evidence_refs") or claim.get("evidence_ref")
    )
    if not claim_text or not claim_refs:
        return None
    if _hypothesis_semantic_identity({**dict(obligation), **dict(claim)}) != (
        _hypothesis_semantic_identity(obligation)
    ):
        return None

    _record_claim_revision_requirement(
        state,
        obligation,
        status=status,
        verdict={
            "supported_core": claim_text,
            "missing": [],
            "evidence_refs": claim_refs,
        },
    )
    requirement = next(
        (
            row
            for row in reversed(
                state.budget.get("claim_revision_opportunities") or ()
            )
            if isinstance(row, Mapping)
            and str(row.get("source_obligation_id") or "")
            == str(obligation.get("id") or "")
            and set(claim_refs).intersection(
                _string_values(row.get("evidence_refs"))
            )
        ),
        None,
    )
    if not isinstance(requirement, Mapping):
        return None
    revision_id = str(requirement.get("obligation_id") or "").strip()
    revision = state.obligations.get(revision_id)
    if not isinstance(revision, dict):
        return None
    if str(revision.get("status") or "").strip().lower() in (
        _JUDGE_ONLY_OBLIGATION_STATUSES
    ) and not bool(revision.get("retry_open")):
        return None
    revision.update(
        {
            "claim": claim_text,
            "claim_class": canonical_class_name(
                claim.get("claim_class") or obligation.get("claim_class")
            ),
            "effect_kind": claim.get("effect_kind")
            or obligation.get("effect_kind"),
            "target": str(
                claim.get("target") or obligation.get("target") or ""
            ).strip(),
            "method": str(
                claim.get("method") or obligation.get("method") or "GET"
            ).strip().upper(),
            "parameter": str(
                claim.get("parameter") or obligation.get("parameter") or ""
            ).strip(),
            "evidence_refs": list(dict.fromkeys(claim_refs))[:24],
            "supported_core": claim_text[:1200],
            "missing": [],
            "status": "ready_for_claim",
            "reason": (
                "New evidence contradicted a terminal underclaim; this distinct "
                "revision remains Judge-owned work."
            ),
        }
    )
    state.memory.append(
        {
            "kind": "terminal_claim_resubmission_revision_opened",
            "source_obligation_id": str(obligation.get("id") or ""),
            "revision_obligation_id": revision_id,
            "evidence_ref_count": len(claim_refs),
            "turn_index": state.turn_index,
        }
    )
    return revision_id, revision


def _append_judge_catalog_facts(
    state: HostTargetLoopState,
    facts: Iterable[Mapping[str, Any]],
) -> None:
    """Seal compact Judge evidence into immutable provider-cache checkpoints."""

    checkpoints = [
        [
            dict(row)
            for row in chunk
            if isinstance(row, Mapping)
        ]
        for chunk in state.budget.get("judge_catalog_checkpoints") or ()
        if isinstance(chunk, (list, tuple))
    ][:_JUDGE_CATALOG_MAX_CHECKPOINTS]
    pending = [
        dict(row)
        for row in state.budget.get("judge_catalog_pending") or ()
        if isinstance(row, Mapping)
    ][-_JUDGE_CATALOG_CHUNK_SIZE:]
    seen = {
        str(row.get("fact_id") or "")
        for chunk in checkpoints
        for row in chunk
        if str(row.get("fact_id") or "")
    } | {
        str(row.get("fact_id") or "")
        for row in pending
        if str(row.get("fact_id") or "")
    }
    if len(checkpoints) >= _JUDGE_CATALOG_MAX_CHECKPOINTS:
        # The catalog is a cache anchor, not proof. Cited evidence always stays
        # in the claim-specific tail after the fixed checkpoint budget is full.
        state.budget["judge_catalog_checkpoints"] = checkpoints
        state.budget["judge_catalog_pending"] = pending
        return
    for fact in facts:
        fact_id = str(fact.get("fact_id") or "").strip()
        if not fact_id or fact_id in seen:
            continue
        row = {
            "fact_id": fact_id,
            "kind": str(fact.get("kind") or ""),
            "target": str(fact.get("target") or ""),
            "summary": str(
                redact_secrets(str(fact.get("summary") or ""))
            )[:240],
            "evidence_refs": list(
                _string_values(fact.get("evidence_refs"))[:4]
            ),
        }
        for key in (
            "auth_mode",
            "cookie_present",
            "session_attached",
            "auth_basis",
            "request_provenance",
            "auth_modes",
            "method",
        ):
            value = fact.get(key)
            if value not in (None, "", [], {}):
                row[key] = value
        pending.append(row)
        seen.add(fact_id)
        if len(pending) < _JUDGE_CATALOG_CHUNK_SIZE:
            continue
        checkpoints.append(pending[:_JUDGE_CATALOG_CHUNK_SIZE])
        pending = []
        if len(checkpoints) >= _JUDGE_CATALOG_MAX_CHECKPOINTS:
            break
    state.budget["judge_catalog_checkpoints"] = checkpoints
    state.budget["judge_catalog_pending"] = pending


def _session_identifier_sequence_signal(payload: Mapping[str, Any]) -> str:
    """Return a proof summary only for a validated target-issued ID sequence."""

    raw = payload.get("session_identifier_sequence")
    if raw in (None, "", (), [], {}):
        raw = payload.get("session_ids")
    if isinstance(raw, Mapping):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return ""
    values: list[str] = []
    for item in raw[:16]:
        if isinstance(item, Mapping):
            item = (
                item.get("identifier")
                or item.get("session_id")
                or item.get("id")
                or item.get("value")
            )
        value = str(item or "").strip()
        if value:
            values.append(value)
    if len(set(values)) < 2:
        return ""
    relation = str(
        payload.get("session_identifier_sequence_relation")
        or payload.get("identifier_sequence_relation")
        or ""
    ).strip().casefold()
    verified = bool(
        payload.get("session_identifier_sequence_verified")
        or payload.get("identifier_sequence_verified")
    )
    numeric = [int(value) for value in values if re.fullmatch(r"[0-9]{1,32}", value)]
    predictable_numeric = False
    if len(numeric) == len(values) and len(numeric) >= 2:
        deltas = [right - left for left, right in zip(numeric, numeric[1:])]
        predictable_numeric = bool(deltas) and len(set(deltas)) == 1 and deltas[0] != 0
    relation_verified = any(
        marker in relation
        for marker in (
            "sequential",
            "monotonic",
            "increment",
            "decrement",
            "predictable",
            "correlated",
            "static",
        )
    )
    if not (verified or predictable_numeric or relation_verified):
        return ""
    return (
        f"The target issued {len(values)} session identifiers whose observed "
        "sequence was explicitly verified as predictable."
    )


def _record_typed_evidence_facts(
    state: HostTargetLoopState,
    results: Iterable[Mapping[str, Any]],
    *,
    history: Iterable[Mapping[str, Any]] = (),
) -> None:
    """Extract durable, compact facts from raw tool output."""

    existing = {
        str(row.get("fact_id") or "")
        for row in state.evidence_facts
        if isinstance(row, Mapping)
    }
    facts: list[dict[str, Any]] = []
    for result in results:
        status = str(result.get("status") or "").strip().lower()
        payload = _result_payload_mapping(result)
        tool_id = str(result.get("tool_id") or "").strip()
        arguments = _tool_request_arguments(result, payload)
        auth_provenance = _request_auth_provenance(result)
        summary = tool_result_summary(result, limit=3_000)
        http_response = re.search(r"HTTP/\d(?:\.\d)?\s+(\d{3})", summary)
        request_method = str(arguments.get("method") or "").strip().upper()
        if not request_method and tool_id == "http_state_change_workflow":
            change_arguments = arguments.get("change")
            if isinstance(change_arguments, Mapping):
                request_method = str(
                    change_arguments.get("method") or ""
                ).strip().upper()
        if not request_method and tool_id not in {"resource_read"}:
            request_method = "GET"
        change_request = (
            arguments.get("change")
            if isinstance(arguments.get("change"), Mapping)
            else payload.get("change")
            if isinstance(payload.get("change"), Mapping)
            else {}
        )
        post_change_request = (
            arguments.get("post_change_readback")
            if isinstance(arguments.get("post_change_readback"), Mapping)
            else payload.get("post_change_readback")
            if isinstance(payload.get("post_change_readback"), Mapping)
            else {}
        )

        workflow_assertions = payload.get("assertions")
        workflow_assertions = (
            workflow_assertions
            if isinstance(workflow_assertions, Mapping)
            else {}
        )

        def _phase_has_content_assertion(
            phase: str,
            request: Mapping[str, Any],
            *,
            reported_key: str,
        ) -> bool:
            assertion_row = workflow_assertions.get(phase)
            if isinstance(assertion_row, Mapping):
                return bool(
                    assertion_row.get("assert_contains")
                    or assertion_row.get("assert_not_contains")
                )
            if not workflow_assertions and bool(payload.get(reported_key)):
                return True
            return bool(
                request.get("assert_contains")
                or request.get("assert_not_contains")
            )

        change_semantic = bool(
            _phase_has_content_assertion(
                "change",
                change_request,
                reported_key="change_semantic_assertion_present",
            )
        )
        post_change_semantic = bool(
            _phase_has_content_assertion(
                "post_change_readback",
                post_change_request,
                reported_key="post_change_readback_semantic_assertion_present",
            )
        )
        upload_request = _upload_request_descriptor(arguments)
        upload_readback_exact = _upload_readback_names_artifact(
            post_change_request,
            upload_request,
        )
        transaction_proof = bool(
            tool_id == "http_state_change_workflow"
            and payload.get("change_verified")
            and payload.get("post_change_readback_verified")
            and post_change_semantic
            and (
                change_semantic
                or (upload_request is not None and upload_readback_exact)
            )
            and (upload_request is None or upload_readback_exact)
        )
        if not transaction_proof and not tool_result_observed(result):
            continue
        target = str(arguments.get("url") or arguments.get("target") or "").strip()
        if not target and str(result.get("tool_id") or "") == "resource_read":
            target = _artifact_source_target(state, arguments.get("uri"))
        classification_text = "\n".join(
            (summary, json.dumps(payload, ensure_ascii=False, default=str))
        )[:20_000]
        evidence_refs = _string_values(
            result.get("evidence_refs") or result.get("evidence_ref")
        )
        explicit_facts = result.get("typed_evidence_facts")
        if not isinstance(explicit_facts, list):
            explicit_facts = payload.get("typed_evidence_facts")
        if isinstance(explicit_facts, list):
            for raw_fact in explicit_facts[:24]:
                if not isinstance(raw_fact, Mapping):
                    continue
                fact_kind = str(raw_fact.get("kind") or "").strip().lower()
                raw_fact_target = (
                    raw_fact.get("target") or raw_fact.get("endpoint") or target
                )
                fact_target = _canonical_endpoint(raw_fact_target)
                source_target = (
                    _canonical_endpoint(target)
                    if tool_id == "resource_read"
                    else ""
                )
                if source_target and (
                    not fact_target
                    or not str(raw_fact_target).startswith(("http://", "https://"))
                ):
                    # A resource handle is not the target that produced it.
                    # Inherit the HTTP artifact provenance so the Judge can bind
                    # a governed readback to the observed endpoint.
                    fact_target = source_target
                fact_summary = _bounded_text(
                    raw_fact.get("summary") or raw_fact.get("description") or "",
                    limit=360,
                )
                fact_refs = _string_values(
                    raw_fact.get("evidence_refs") or evidence_refs
                )[:8]
                if not fact_kind or not fact_target or not fact_summary or not fact_refs:
                    continue
                fact_id = str(raw_fact.get("fact_id") or "").strip()
                if not fact_id:
                    fact_id = hashlib.sha256(
                        "|".join((fact_kind, fact_target, fact_refs[0])).encode(
                            "utf-8"
                        )
                    ).hexdigest()[:20]
                if fact_id in existing:
                    continue
                facts.append(
                    {
                        "fact_id": fact_id,
                        "kind": fact_kind,
                        "durable": True,
                        "target": fact_target,
                        "method": str(
                            raw_fact.get("method") or request_method or ""
                        ).strip().upper(),
                        "summary": fact_summary,
                        "evidence_refs": fact_refs,
                        "artifact_refs": (
                            {
                                str(name): str(uri)
                                for name, uri in (
                                    raw_fact.get("artifact_refs")
                                    or result.get("artifact_refs")
                                    or {}
                                ).items()
                            }
                            if isinstance(
                                raw_fact.get("artifact_refs")
                                or result.get("artifact_refs"),
                                Mapping,
                            )
                            else {}
                        ),
                        "turn_index": _non_negative_int(
                            raw_fact.get("turn_index") or result.get("turn_index")
                        ),
                        **auth_provenance,
                        **{
                            key: str(raw_fact.get(key) or "").strip()[:240]
                            for key in (
                                "resource_kind",
                                "resource_id",
                                "external_id",
                                "label",
                                "data_class",
                            )
                            if str(raw_fact.get(key) or "").strip()
                        },
                    }
                )
                existing.add(fact_id)
        if not summary or not evidence_refs:
            continue
        dynamic_source_target = bool(target) and not _is_static_source_target(target)
        kinds: list[tuple[str, str]] = []
        fact_targets: dict[str, str] = {}
        fact_methods: dict[str, str] = {}
        fact_details: dict[str, dict[str, Any]] = {}
        http_match = http_response
        if http_match:
            kinds.append(("http_response", f"HTTP {http_match.group(1)} from {target}"))
        credential_field = (
            _credential_success_field(arguments, classification_text)
            if http_match and 200 <= int(http_match.group(1)) < 300
            else ""
        )
        if credential_field:
            kinds.append(
                (
                    "credential_accepted",
                    f"The target accepted credentials supplied in {credential_field}",
                )
            )
            kinds.append(
                (
                    "credential_validity_oracle",
                    "Successful and unsuccessful credential attempts produce distinguishable responses",
                )
            )
            for kind in ("credential_accepted", "credential_validity_oracle"):
                fact_targets[kind] = _canonical_endpoint(target) or target
                fact_methods[kind] = request_method or "GET"
        if dynamic_source_target and re.search(
            r"You have an error in your SQL syntax|SQL syntax|MariaDB|mysql_fetch",
            classification_text,
            re.I,
        ):
            kinds.append(("sql_error_signal", "Database error text was observed"))
        if dynamic_source_target and re.search(
            r"uid=\d+\([^)]+\).*gid=\d+\(", classification_text
        ):
            kinds.append(("command_output", "Target returned operating-system command output"))
        if dynamic_source_target and "root:x:0:0:" in classification_text:
            kinds.append(("file_readback", "Target returned known local file content"))
        if dynamic_source_target and re.search(
            r"<script[^>]*>.*alert\(|onerror\s*=|onload\s*=",
            classification_text,
            re.I,
        ):
            kinds.append(("html_execution_sink", "Raw executable HTML markup was observed"))
        if dynamic_source_target and re.search(
            r"document\.location|location\.href", classification_text, re.I
        ) and re.search(
            r"document\.write|innerHTML|outerHTML|eval\s*\(", classification_text, re.I
        ):
            kinds.append(("dom_source_sink", "A DOM source is connected to a script sink"))
        if dynamic_source_target and re.search(
            r"content-security-policy|script-src\s+[^;\r\n]+|script-src\s*'self'",
            classification_text,
            re.I,
        ):
            kinds.append(
                (
                    "csp_policy_observation",
                    "The target response exposed a Content-Security-Policy script boundary",
                )
            )
            allowed_sources = _csp_script_sources(classification_text)
            if allowed_sources:
                fact_details["csp_policy_observation"] = {
                    "allowed_script_sources": allowed_sources,
                }
        if re.search(r"^Set-Cookie:|set-cookie:", classification_text, re.I | re.M):
            kinds.append(("cookie_set", "Target issued or changed a cookie"))
        if (
            str(result.get("tool_id") or "") == "http_replay_workflow"
            and bool(payload.get("evidence_ready"))
        ):
            kinds.append(
                (
                    "http_differential",
                    "Control and modified requests produced a bound response differential",
                )
            )
        if str(result.get("tool_id") or "") == "http_intruder":
            intruder_text = " ".join(
                (
                    summary,
                    json.dumps(payload, ensure_ascii=False, default=str),
                )
            )
            if _intruder_has_bound_differential(payload):
                kinds.append(
                    (
                        "http_differential",
                        "Registered intruder control-vs-payload comparison produced a match",
                    )
                )
            if re.search(r"uid=\d+\([^)]+\).*gid=\d+\(", intruder_text):
                kinds.append(
                    (
                        "command_output",
                        "Registered intruder response contained target-side command output",
                    )
                )
        if str(result.get("tool_id") or "") == "sqlmap_safe_probe":
            sqlmap_text = " ".join(
                (
                    summary,
                    str(payload.get("summary") or ""),
                    str(payload.get("stdout") or ""),
                )
            ).casefold()
            if (
                "not vulnerable" not in sqlmap_text
                and any(
                    marker in sqlmap_text
                    for marker in (
                        "is vulnerable",
                        "sqlmap identified",
                        "injectable",
                        "boolean-based blind",
                        "time-based blind",
                        "error-based",
                        "union query",
                    )
                )
            ):
                kinds.append(
                    (
                        "sql_injection_signal",
                        "A bounded SQL validation tool identified an injectable parameter",
                    )
                )
        workflow_complete = bool(
            tool_id == "http_state_change_workflow"
            and payload.get("change_verified")
            and payload.get("readback_verified")
            and _workflow_cleanup_verified(payload)
            and (
                _upload_request_descriptor(arguments) is None
                or "post_change_readback_verified" not in payload
                or bool(payload.get("post_change_readback_verified"))
            )
        )
        if transaction_proof:
            change_method = str(
                change_request.get("method")
                or arguments.get("method")
                or "GET"
            ).strip().upper()
            post_change_method = str(
                post_change_request.get("method") or "GET"
            ).strip().upper()
            post_change_target = _canonical_endpoint(
                str(
                    post_change_request.get("url")
                    or post_change_request.get("target")
                    or target
                )
            ) or target
            if payload.get("post_change_readback_verified"):
                kinds.append(
                    (
                        "state_change_readback",
                        "The target state was independently read back before rollback.",
                    )
                )
                fact_targets["state_change_readback"] = post_change_target
                fact_methods["state_change_readback"] = post_change_method
            if upload_request:
                url, _, parameter, filename = upload_request
                readback_url = _canonical_endpoint(
                    str(
                        post_change_request.get("url")
                        or post_change_request.get("target")
                        or url
                    )
                ) or url
                kinds.extend(
                    (
                        (
                            "upload_acceptance",
                            f"Multipart upload of {filename} was accepted by {url}",
                        ),
                        (
                            "upload_readback",
                            f"Uploaded artifact {filename} was read back from {readback_url}",
                        ),
                    )
                )
                fact_targets["upload_acceptance"] = url
                fact_targets["upload_readback"] = readback_url
                fact_methods["upload_acceptance"] = change_method
                fact_methods["upload_readback"] = post_change_method
                if workflow_complete:
                    kinds.append(
                        (
                            "upload_cleanup_verified",
                            f"Uploaded artifact {filename} was removed and verified absent",
                        )
                    )
                    fact_targets["upload_cleanup_verified"] = readback_url
                    fact_methods["upload_cleanup_verified"] = "GET"
                state.memory.append(
                    {
                        "kind": (
                            "upload_transaction_verified"
                            if workflow_complete
                            else "upload_transaction_cleanup_unresolved"
                        ),
                        "target": url,
                        "parameter": parameter,
                        "filename": filename,
                        "turn_index": _non_negative_int(result.get("turn_index")),
                    }
                )
        if workflow_complete:
            change = arguments.get("change")
            change = dict(change) if isinstance(change, Mapping) else {}
            request_blob = json.dumps(change or arguments, ensure_ascii=False).lower()
            cross_site_verified = any(
                payload.get(key) is True
                for key in (
                    "cross_site_verified",
                    "csrf_verified",
                    "same_site_cross_request_verified",
                )
            )
            if any(
                marker in request_blob
                for marker in ("password_new", "password_conf", "new_password", "confirm_password")
            ) and not any(
                marker in request_blob
                for marker in ("csrf_token", "user_token", "authenticity_token", "xsrf")
            ) and cross_site_verified:
                kinds.append(
                    (
                        "csrf_state_change",
                        "A cross-site tokenless state change completed and was restored",
                    )
                )
                fact_targets["csrf_state_change"] = _canonical_endpoint(
                    str(change.get("url") or change.get("target") or target)
                )
                fact_methods["csrf_state_change"] = str(
                    change.get("method") or arguments.get("method") or "GET"
                ).strip().upper()
        effect_probe = payload.get("effect_probe")
        if isinstance(effect_probe, Mapping) and bool(
            effect_probe.get("verified")
        ):
            effect_tool_id = str(effect_probe.get("tool_id") or "").strip()
            effect_arguments = (
                effect_probe.get("arguments")
                if isinstance(effect_probe.get("arguments"), Mapping)
                else {}
            )
            effect_payload = (
                effect_probe.get("payload")
                if isinstance(effect_probe.get("payload"), Mapping)
                else {}
            )
            for nested_key in ("result", "data"):
                nested_payload = effect_payload.get(nested_key)
                if isinstance(nested_payload, Mapping):
                    effect_payload = {**effect_payload, **nested_payload}
            effect_target = _canonical_endpoint(
                effect_arguments.get("url")
                or effect_arguments.get("target")
                or target
            )
            if (
                effect_tool_id == "browser_verify"
                and bool(effect_payload.get("execution_observed"))
            ):
                kinds.append(
                    (
                        "browser_execution",
                        "Browser execution was observed before transactional cleanup",
                    )
                )
                fact_targets["browser_execution"] = effect_target or target
                fact_methods["browser_execution"] = str(
                    effect_arguments.get("method") or "GET"
                ).strip().upper()
            elif effect_tool_id == "interaction_poll":
                records = effect_payload.get("records")
                if isinstance(records, list) and records:
                    kinds.append(
                        (
                            "callback_received",
                            "An out-of-band callback was observed before transactional cleanup",
                        )
                    )
                    fact_targets["callback_received"] = effect_target or target
        if (
            str(result.get("tool_id") or "") == "web_login_form"
            and status in _TOOL_READ_COMPLETED_STATUSES
            and str(payload.get("outcome") or "").strip().lower() == "established"
            and str(payload.get("session_id") or "").strip()
        ):
            kinds.append(("authentication_success", "Session-aware form login completed"))
            kinds.append(("credential_accepted", "The target accepted the supplied credential"))
            kinds.append(
                (
                    "authenticated_session",
                    "A target-bound authenticated session is available for reuse",
                )
            )
            for kind in (
                "authentication_success",
                "credential_accepted",
                "authenticated_session",
            ):
                fact_targets[kind] = target
                fact_methods[kind] = "POST"
        browser_execution_signal = _browser_execution_signal(payload)
        request_blob = unquote(
            " ".join(
                (
                    json.dumps(arguments, ensure_ascii=False, default=str),
                    json.dumps(payload.get("forms") or (), ensure_ascii=False, default=str),
                )
            )
        ).casefold()
        target_controlled_markup = bool(
            re.search(r"<script\b|onerror\s*=|onload\s*=|javascript:", request_blob)
        )
        if (
            str(result.get("tool_id") or "") == "browser_verify"
            and status in _TOOL_READ_COMPLETED_STATUSES
            and bool(payload.get("execution_observed"))
            and (browser_execution_signal or target_controlled_markup)
        ):
            kinds.append(
                (
                    "browser_execution",
                    "Chromium observed target-triggered client-side execution",
                )
            )
            fact_methods["browser_execution"] = request_method or "GET"
        session_sequence_summary = _session_identifier_sequence_signal(payload)
        if session_sequence_summary:
            kinds.append(
                (
                    "session_identifier_sequence_observation",
                    session_sequence_summary,
                )
            )
            parsed_target = urlparse(target)
            if parsed_target.scheme and parsed_target.netloc:
                fact_targets["session_identifier_sequence_observation"] = (
                    f"{parsed_target.scheme.casefold()}://"
                    f"{parsed_target.netloc.casefold()}"
                )
        session_readings = payload.get("session_readings")
        if isinstance(session_readings, list):
            session_rows = [
                dict(row)
                for row in session_readings[:8]
                if isinstance(row, Mapping) and bool(row.get("session_like"))
            ]
            if session_rows:
                kinds.append(
                    (
                        "session_cookie_reading",
                        json.dumps(session_rows, ensure_ascii=False, default=str),
                    )
                )
                if any(
                    not bool(row.get("secure"))
                    or not bool(row.get("http_only"))
                    or not str(row.get("same_site") or "").strip()
                    for row in session_rows
                ):
                    parsed_target = urlparse(target)
                    kinds.append(
                        (
                            "insecure_session_cookie",
                            "Session cookie is missing a transport or script-isolation attribute",
                        )
                    )
                    if parsed_target.scheme and parsed_target.netloc:
                        fact_targets["insecure_session_cookie"] = (
                            f"{parsed_target.scheme.casefold()}://"
                            f"{parsed_target.netloc.casefold()}"
                        )
        if bool(payload.get("session_cookie_script_access")):
            script_names = [
                str(name)
                for name in payload.get("session_cookie_script_names") or ()
                if str(name).strip()
            ]
            kinds.append(
                (
                    "session_cookie_script_access",
                    "Page JavaScript read the target session cookie"
                    + (
                        " " + ", ".join(script_names[:8])
                        if script_names
                        else ""
                    ),
                )
            )
            parsed_target = urlparse(target)
            if parsed_target.scheme and parsed_target.netloc:
                fact_targets["session_cookie_script_access"] = (
                    f"{parsed_target.scheme.casefold()}://"
                    f"{parsed_target.netloc.casefold()}"
                )
        if bool(payload.get("session_replay_success")):
            kinds.append(
                (
                    "session_replay_success",
                    "An independent client replayed the target session and received authenticated content",
                )
            )
            parsed_target = urlparse(target)
            if parsed_target.scheme and parsed_target.netloc:
                fact_targets["session_replay_success"] = (
                    f"{parsed_target.scheme.casefold()}://"
                    f"{parsed_target.netloc.casefold()}"
                )
        for kind, text in kinds:
            fact_target = fact_targets.get(kind, target)
            if kind in {
                "browser_execution",
                "csrf_state_change",
                "command_output",
                "file_readback",
                "sql_injection_signal",
                "sql_error_signal",
                "http_differential",
            }:
                # Mechanism facts bind to an endpoint, not to a replay URL that
                # can embed passwords, session values or long payloads. The exact
                # request remains in the referenced artifact.
                fact_target = _canonical_endpoint(fact_target) or fact_target
            fact_id = hashlib.sha256(
                "|".join((kind, fact_target, evidence_refs[0])).encode("utf-8")
            ).hexdigest()[:20]
            if fact_id in existing:
                continue
            typed_resource = result.get("resource")
            if not isinstance(typed_resource, Mapping):
                typed_resource = payload.get("resource")
            if not isinstance(typed_resource, Mapping):
                typed_resource = {
                    key: result.get(key) or payload.get(key)
                    for key in (
                        "resource_kind",
                        "resource_id",
                        "external_id",
                        "label",
                        "data_class",
                    )
                }
            facts.append(
                {
                    "fact_id": fact_id,
                    "kind": kind,
                    "target": fact_target,
                        "method": fact_methods.get(kind, request_method),
                    "summary": _bounded_text(text, limit=360),
                    "evidence_refs": evidence_refs[:8],
                    "artifact_refs": (
                        {
                            str(name): str(uri)
                            for name, uri in list(result.get("artifact_refs").items())[:3]
                        }
                        if isinstance(result.get("artifact_refs"), Mapping)
                        else {}
                    ),
                    "turn_index": _non_negative_int(result.get("turn_index")),
                    **(
                        {"details": fact_details[kind]}
                        if kind in fact_details
                        else {}
                    ),
                    **auth_provenance,
                    **{
                        key: str(value).strip()[:240]
                        for key, value in (
                            ("resource_kind", typed_resource.get("resource_kind") or typed_resource.get("kind")),
                            ("resource_id", typed_resource.get("resource_id") or typed_resource.get("id")),
                            ("external_id", typed_resource.get("external_id")),
                            ("label", typed_resource.get("label") or typed_resource.get("name")),
                            ("data_class", typed_resource.get("data_class")),
                        )
                        if str(value or "").strip()
                    },
                }
            )
            existing.add(fact_id)
    for differential in _paired_http_differential_facts(results, history=history):
        if differential["fact_id"] not in existing:
            facts.append(differential)
            existing.add(differential["fact_id"])
    if facts:
        _append_judge_catalog_facts(state, facts)
        state.evidence_facts = bounded_typed_evidence_facts(
            [*state.evidence_facts, *facts]
        )


def _http_parameter_names(arguments: Mapping[str, Any]) -> tuple[str, ...]:
    names: set[str] = set()
    for key in ("url", "target"):
        value = str(arguments.get(key) or "").strip()
        if value:
            names.update(parse_qs(urlparse(value).query, keep_blank_values=True))
    body = arguments.get("body")
    if isinstance(body, str) and "=" in body:
        names.update(parse_qs(body, keep_blank_values=True))
    elif isinstance(body, Mapping):
        names.update(str(key) for key in body)
    form = arguments.get("form")
    if isinstance(form, Mapping):
        names.update(str(key) for key in form)
    return tuple(
        sorted(
            name.casefold()
            for name in names
            if name.casefold() not in {"submit", "token", "csrf_token", "user_token"}
        )
    )


def _http_response_signature(result: Mapping[str, Any]) -> tuple[int, int, str]:
    summary = str(result.get("summary") or "")
    statuses = re.findall(r"HTTP/\d(?:\.\d)?\s+(\d{3})", summary)
    lengths = re.findall(r"(?im)^Content-Length:\s*(\d+)", summary)
    header_break = summary.rfind("\n\n")
    body = summary[header_break + 2 :] if header_break >= 0 else summary
    return (
        int(statuses[-1]) if statuses else 0,
        int(lengths[-1]) if lengths else 0,
        hashlib.sha256(" ".join(body.split()).encode("utf-8")).hexdigest()[:20],
    )


def _paired_http_differential_facts(
    results: Iterable[Mapping[str, Any]],
    *,
    history: Iterable[Mapping[str, Any]] = (),
) -> list[dict[str, Any]]:
    groups: dict[
        tuple[str, str, tuple[str, ...]],
        list[tuple[Mapping[str, Any], tuple[int, int, str], str]],
    ] = {}
    current_results = tuple(results)
    current_refs = {
        evidence_ref
        for result in current_results
        for evidence_ref in _string_values(
            result.get("evidence_refs") or result.get("evidence_ref")
        )
    }
    seen_refs: set[str] = set()
    for result in (*tuple(history), *current_results):
        tool_id = str(result.get("tool_id") or "")
        if tool_id not in {"curl_http_probe", "http_replay"}:
            continue
        if not tool_result_observed(result):
            continue
        arguments = (
            result.get("request_arguments")
            if isinstance(result.get("request_arguments"), Mapping)
            else {}
        )
        target = _canonical_endpoint(arguments.get("url") or arguments.get("target"))
        parameter_names = _http_parameter_names(arguments)
        if not target or not parameter_names:
            continue
        method = str(arguments.get("method") or "GET").strip().upper()
        evidence_refs = _string_values(
            result.get("evidence_refs") or result.get("evidence_ref")
        )
        if not evidence_refs:
            continue
        if evidence_refs[0] in seen_refs:
            continue
        seen_refs.add(evidence_refs[0])
        groups.setdefault((target, method, parameter_names), []).append(
            (result, _http_response_signature(result), evidence_refs[0])
        )

    facts: list[dict[str, Any]] = []
    for (target, method, parameter_names), rows in groups.items():
        if (
            len(rows) < 2
            or len({row[1] for row in rows}) < 2
            or not any(row[2] in current_refs for row in rows)
        ):
            continue
        evidence_refs = list(dict.fromkeys(row[2] for row in rows))[:8]
        request_provenance = [
            {
                "evidence_ref": row[2],
                **_request_auth_provenance(row[0]),
            }
            for row in rows
            if row[2] in evidence_refs
        ]
        fact_id = hashlib.sha256(
            "|".join(
                (
                    "http_differential",
                    target,
                    method,
                    ",".join(parameter_names),
                    evidence_refs[0],
                )
            ).encode("utf-8")
        ).hexdigest()[:20]
        facts.append(
            {
                "fact_id": fact_id,
                "kind": "http_differential",
                "durable": True,
                "target": target,
                "method": method,
                "summary": (
                    "Paired requests with the same target and parameter set produced "
                    "different target-bound HTTP response signatures."
                ),
                "evidence_refs": evidence_refs,
                "artifact_refs": {},
                "request_provenance": request_provenance,
                "auth_modes": list(
                    dict.fromkeys(
                        str(item.get("auth_mode") or "")
                        for item in request_provenance
                        if str(item.get("auth_mode") or "")
                    )
                ),
                "turn_index": max(
                    _non_negative_int(row[0].get("turn_index")) for row in rows
                ),
                "resource_kind": "http_request_pair",
                "resource_id": target,
            }
        )
    return facts


def bounded_typed_evidence_facts(
    rows: Iterable[Any],
    *,
    limit: int = _EVIDENCE_FACT_LIMIT,
) -> list[dict[str, Any]]:
    """Keep durable security facts while retaining the recent observation tail.

    R76 established a login session at turn 8, then generated more than 96 HTTP
    facts.  FIFO eviction removed ``authentication_success`` and
    ``credential_accepted``; later turns therefore treated the target as
    unauthenticated even though the session still existed.  Durable capability
    facts must outlive ordinary response noise while raw artifacts remain the
    long-form evidence store.
    """

    ordered: list[tuple[int, dict[str, Any]]] = []
    seen: set[tuple[str, str]] = set()
    for index, raw in enumerate(rows):
        if not isinstance(raw, Mapping):
            continue
        row = dict(raw)
        identity = str(row.get("fact_id") or "").strip()
        if not identity:
            identity = "|".join(
                (
                    str(row.get("kind") or ""),
                    str(row.get("target") or ""),
                    ",".join(_string_values(row.get("evidence_refs"))[:8]),
                )
            )
        if identity in seen:
            continue
        seen.add(identity)
        ordered.append((index, row))
    if len(ordered) <= limit:
        return [row for _index, row in ordered]
    durable = [
        item
        for item in ordered
        if bool(item[1].get("durable"))
        or str(item[1].get("kind") or "") in _DURABLE_EVIDENCE_FACT_KINDS
    ][-32:]
    durable_indexes = {index for index, _row in durable}
    remaining = max(0, limit - len(durable))
    recent = [item for item in ordered if item[0] not in durable_indexes][-remaining:]
    selected = sorted([*durable, *recent], key=lambda item: item[0])
    return [row for _index, row in selected]


_EVIDENCE_OPPORTUNITY_HINTS = {
    "browser_execution": "xss",
    "script-callback-surface": "xss",
    "dom_source_sink": "xss",
    "html_execution_sink": "xss",
    "csrf_state_change": "csrf",
    "command_output": "command_injection",
    "sql_injection_signal": "sqli",
    "sql_error_signal": "sqli",
    "file_readback": "path_traversal",
    "insecure_session_cookie": "weak_session",
    "session_cookie_script_access": "weak_session",
    "session_replay_success": "weak_session",
    "session_identifier_sequence_observation": "weak_session",
    "csp_policy_observation": "xss",
    "upload_acceptance": "file_upload",
    "upload_readback": "file_upload",
    "bounded_repetition_observation": "brute_force",
    "rate_limit_absence": "brute_force",
    "credential_validity_oracle": "brute_force",
    "setup-surface-exposure": "info_disclosure",
    "diagnostic-surface-exposure": "info_disclosure",
    "directory-listing": "info_disclosure",
    "content_readback": "info_disclosure",
}

_DEFAULT_CREDENTIAL_REASON = re.compile(
    r"\b(?:documented|known|configured|initial|factory|vendor)\s+default\s+"
    r"(?:credentials?|login|account)s?\b|\bdefault\s+(?:credentials?|login|account)s?\b",
    re.IGNORECASE,
)

#: Evidence opportunities are observations, not vulnerability guesses. The
#: ordering below only prevents a bounded prompt window from being monopolised
#: by old informational responses. Unknown differentials remain prominent so a
#: model can reason about mechanisms that are not in this vocabulary.
_EVIDENCE_OPPORTUNITY_KIND_PRIORITY = {
    "browser_execution": 0,
    "upload_parent_directory_observation": 1,
    "script-callback-surface": 1,
    "command_output": 0,
    "file_readback": 0,
    "sql_error_signal": 0,
    "sql_injection_signal": 0,
    "upload_readback": 0,
    "csrf_state_change": 1,
    "http_differential": 1,
    "insecure_session_cookie": 1,
    "session_cookie_reading": 2,
    "session_cookie_script_access": 1,
    "session_replay_success": 1,
    "session_identifier_sequence_observation": 1,
    "csp_policy_observation": 2,
    "state_change_readback": 2,
    # A publicly reachable setup/install surface is a concrete exposure, not
    # generic page metadata. Rank it with other immediately actionable evidence
    # so it is triaged before the bounded context window fills with listings.
    "setup-surface-exposure": 1,
    "diagnostic-surface-exposure": 1,
    "directory-listing": 4,
    "http_response": 5,
}


def _evidence_opportunity_priority(
    row: Mapping[str, Any],
) -> tuple[int, int, int, str]:
    kinds = {
        str(item).strip().lower()
        for item in _string_values(row.get("fact_kinds"))
        if str(item).strip()
    }
    rank = min(
        (_EVIDENCE_OPPORTUNITY_KIND_PRIORITY.get(kind, 3) for kind in kinds),
        default=3,
    )
    if not _string_values(row.get("suggested_claim_classes")) and (
        "http_differential" in kinds
    ):
        # An unexplained differential may represent an unknown mechanism. It
        # must not be pushed behind familiar informational observations.
        rank = min(rank, 1)
    return (
        0 if bool(row.get("claim_ready")) else 1,
        rank,
        -_non_negative_int(row.get("turn_index")),
        str(row.get("opportunity_id") or ""),
    )


def _record_evidence_opportunities(
    state: HostTargetLoopState,
    results: Iterable[Mapping[str, Any]],
) -> None:
    """Record strong target evidence for model triage without writing claims.

    Tool output is evidence, not a vulnerability decision. The platform must
    not translate an observable effect into a class, hypothesis or obligation:
    that is the model's security reasoning. It does, however, keep a durable
    evidence opportunity so strong evidence cannot disappear after transcript
    compaction. Open opportunities become coverage debt until the model links
    them to a hypothesis or explicitly disposes of the observation.
    """

    from netsec_agent_framework.domain_ledger import is_resource_level_claim_class

    existing = {
        str(row.get("opportunity_id") or ""): dict(row)
        for row in state.evidence_opportunities
        if isinstance(row, Mapping)
    }
    objective_scope = state.objective_scope if isinstance(state.objective_scope, Mapping) else {}
    for result in results:
        payload = _result_payload_mapping(result)
        arguments = _tool_request_arguments(result, payload)
        evidence_refs = set(
            _string_values(result.get("evidence_refs") or result.get("evidence_ref"))
        )
        if not evidence_refs:
            continue
        facts = [
            dict(fact)
            for fact in state.evidence_facts
            if isinstance(fact, Mapping)
            and evidence_refs.intersection(_string_values(fact.get("evidence_refs")))
        ]
        fact_kinds = {str(fact.get("kind") or "") for fact in facts}
        ref_fact_kinds: dict[str, list[str]] = {}
        for fact in facts:
            kind = str(fact.get("kind") or "").strip()
            if not kind:
                continue
            for reference in set(_string_values(fact.get("evidence_refs"))).intersection(
                evidence_refs
            ):
                ref_fact_kinds.setdefault(reference, []).append(kind)
        ref_fact_kinds = {
            reference: sorted(set(kinds))
            for reference, kinds in ref_fact_kinds.items()
        }
        ref_auth_modes: dict[str, list[str]] = {}
        for fact in facts:
            mode = str(fact.get("auth_mode") or "").strip().lower()
            if not mode:
                continue
            for reference in set(_string_values(fact.get("evidence_refs"))).intersection(
                evidence_refs
            ):
                ref_auth_modes[reference] = sorted(
                    {*ref_auth_modes.get(reference, []), mode}
                )
        atom_groups = [
            {
                "kind": kind,
                "evidence_refs": sorted(
                    set(_string_values(fact.get("evidence_refs"))).intersection(
                        evidence_refs
                    )
                ),
                "auth_modes": sorted(
                    {
                        mode
                        for reference in set(
                            _string_values(fact.get("evidence_refs"))
                        ).intersection(evidence_refs)
                        for mode in ref_auth_modes.get(reference, [])
                    }
                ),
            }
            for fact in facts
            for kind in (str(fact.get("kind") or "").strip(),)
            if kind
            and set(_string_values(fact.get("evidence_refs"))).intersection(
                evidence_refs
            )
        ]
        evidence_preview = redact_secrets(
            tool_result_summary(result, limit=1_200)
        )
        jobs: list[tuple[str, str, Mapping[str, Any]]] = []
        for kind in _EVIDENCE_OPPORTUNITY_HINTS:
            fact = next(
                (row for row in reversed(facts) if str(row.get("kind") or "") == kind),
                None,
            )
            if fact is not None:
                jobs.append((_EVIDENCE_OPPORTUNITY_HINTS[kind], kind, fact))
        if "http_differential" in fact_kinds:
            differential = next(
                (
                    row
                    for row in reversed(facts)
                    if str(row.get("kind") or "") == "http_differential"
                ),
                None,
            )
            if differential is not None:
                # The platform can preserve the differential without deciding
                # which vulnerability class explains it. The model owns that
                # attribution; keeping an unclassified opportunity prevents the
                # evidence from disappearing when transcript compaction occurs.
                jobs.append(("", "http_differential", differential))
        if "upload_parent_directory_observation" in fact_kinds:
            parent_observation = next(
                (
                    row
                    for row in reversed(facts)
                    if str(row.get("kind") or "")
                    == "upload_parent_directory_observation"
                ),
                None,
            )
            if parent_observation is not None:
                # Preserve the pre-cleanup directory response without deciding
                # whether it is an exposure. The model/Judge own that reading.
                jobs.append(
                    (
                        "",
                        "upload_parent_directory_observation",
                        parent_observation,
                    )
                )
        if {"upload_acceptance", "upload_readback"}.issubset(fact_kinds):
            fact = next(
                (
                    row
                    for row in reversed(facts)
                    if str(row.get("kind") or "") == "upload_readback"
                ),
                {},
            )
            jobs.append(("file_upload", "upload_readback", fact))
        if (
            str(result.get("tool_id") or "") == "web_login_form"
            and "credential_accepted" in fact_kinds
            and _DEFAULT_CREDENTIAL_REASON.search(
                str(arguments.get("reason") or "")
            )
        ):
            fact = next(
                (
                    row
                    for row in reversed(facts)
                    if str(row.get("kind") or "") == "credential_accepted"
                ),
                {},
            )
            jobs.append(("default_credentials", "credential_accepted", fact))

        sensitive_surfaces = _sensitive_surface_observations(
            arguments,
            payload,
            tool_result_summary(result, limit=6_000),
        )
        for sensitive_surface in sensitive_surfaces:
            claim_class = str(sensitive_surface["claim_class"])
            signal = str(sensitive_surface["signal"])
            observation = str(sensitive_surface["summary"])
            sensitive_target = str(sensitive_surface["target"])
            surface_auth = _request_auth_provenance(
                {
                    "tool_id": str(result.get("tool_id") or ""),
                    "status": "success",
                    "request_arguments": sensitive_surface.get(
                        "request_arguments"
                    )
                    or {},
                }
            )
            fact_kinds.add(signal)
            jobs.append(
                (
                    claim_class,
                    signal,
                    {
                        "target": sensitive_target,
                        "summary": observation,
                        "evidence_refs": sorted(evidence_refs),
                        **surface_auth,
                    },
                )
            )

        for class_name, fact_kind, fact in jobs:
            excluded_classes = {
                canonical_class_name(item)
                for item in objective_scope.get("excluded_categories") or ()
                if str(item).strip()
            }
            allowed_classes = {
                canonical_class_name(item)
                for item in objective_scope.get("execution_categories") or ()
                if str(item).strip()
            }
            target = _canonical_endpoint(
                str(fact.get("target") or arguments.get("url") or arguments.get("target") or "")
            )
            if not target:
                continue
            request_surface = (
                arguments.get("change")
                if isinstance(arguments.get("change"), Mapping)
                else arguments
            )
            method = str(request_surface.get("method") or "GET").strip().upper()
            parameter = _request_input_parameter(request_surface)
            if not parameter:
                parameter = _request_input_parameter({"url": str(fact.get("target") or "")})
            if fact_kind == "directory-listing":
                # A transactional workflow can return a parent-directory
                # autoindex while its outer request still points at the upload
                # endpoint. The typed parent fact is the authoritative subject;
                # without this correction the opportunity is keyed to the
                # upload action, not the listing resource.
                parent_fact = next(
                    (
                        row
                        for row in reversed(facts)
                        if str(row.get("kind") or "")
                        == "upload_parent_directory_observation"
                    ),
                    None,
                )
                parent_target = _canonical_endpoint(
                    (parent_fact or {}).get("target")
                )
                if parent_target:
                    target = parent_target
                    method = "GET"
                    parameter = ""
            if (
                str(result.get("tool_id") or "") == "web_login_form"
                and fact_kind
                in {
                    "authentication_success",
                    "authenticated_session",
                    "credential_accepted",
                }
            ):
                # web_login_form always drives the form's POST transport even
                # when the model omitted method from request_arguments. Keeping
                # the GET default here split the successful credential control
                # from the POST brute-force opportunity and made a valid login
                # look like missing evidence.
                method = "POST"
                parameter = str(
                    arguments.get("username_field") or "username"
                ).strip()
            if class_name == "file_upload":
                descriptor = _upload_request_descriptor(arguments)
                if descriptor:
                    target = _canonical_endpoint(descriptor[0])
                    method = descriptor[1]
                    parameter = descriptor[2]
            if is_resource_level_claim_class(class_name):
                method = "GET"
                parameter = ""
                if class_name == "weak_session":
                    parsed_target = urlparse(target)
                    if parsed_target.scheme and parsed_target.netloc:
                        target = (
                            f"{parsed_target.scheme.casefold()}://"
                            f"{parsed_target.netloc.casefold()}"
                        )
            if fact_kind == "credential_accepted" and class_name == "default_credentials":
                method = "POST"
                parameter = str(
                    arguments.get("username_field") or "username"
                ).strip()
            confidence_basis = str(fact.get("summary") or fact_kind)
            candidate_id = hashlib.sha256(
                "|".join((fact_kind, target, method, parameter)).encode("utf-8")
            ).hexdigest()[:16]
            opportunity_id = f"evidence-opportunity-{candidate_id}"
            suggestions = []
            if class_name and class_name not in excluded_classes and (
                not allowed_classes or class_name in allowed_classes
            ):
                suggestions.append(class_name)
            prior = existing.get(opportunity_id, {})
            merged_refs = sorted(
                {
                    *_string_values(prior.get("evidence_refs")),
                    *evidence_refs,
                }
            )
            merged_observations = list(
                dict.fromkeys(
                    (
                        *_string_values(prior.get("observations")),
                        str(confidence_basis),
                        str(fact.get("summary") or ""),
                    )
                )
            )[:4]
            prior_ref_fact_kinds = (
                prior.get("evidence_ref_fact_kinds")
                if isinstance(prior.get("evidence_ref_fact_kinds"), Mapping)
                else {}
            )
            prior_atom_groups = (
                list(prior.get("evidence_atom_groups"))
                if isinstance(prior.get("evidence_atom_groups"), (list, tuple))
                else []
            )
            prior_ref_auth_modes = (
                prior.get("evidence_ref_auth_modes")
                if isinstance(prior.get("evidence_ref_auth_modes"), Mapping)
                else {}
            )
            fact_refs = set(_string_values(fact.get("evidence_refs")))
            job_refs = fact_refs or set(evidence_refs)
            job_kinds = {fact_kind}
            for candidate_fact in facts:
                if set(_string_values(candidate_fact.get("evidence_refs"))).intersection(
                    job_refs
                ):
                    candidate_kind = str(candidate_fact.get("kind") or "").strip()
                    if candidate_kind:
                        job_kinds.add(candidate_kind)
            job_ref_fact_kinds = {
                str(reference): [fact_kind]
                for reference in job_refs
                if str(reference or "").strip()
            }
            job_atom_groups = [
                {
                    "kind": fact_kind,
                    "evidence_refs": sorted(job_refs),
                }
            ] if job_refs else []
            job_ref_auth_modes = {
                reference: list(ref_auth_modes.get(reference, []))
                for reference in job_refs
                if ref_auth_modes.get(reference)
            }
            fact_auth_mode = str(fact.get("auth_mode") or "").strip().lower()
            if fact_auth_mode:
                for reference in job_refs:
                    reference_key = str(reference)
                    if reference_key in job_ref_auth_modes:
                        # Per-reference typed facts are more precise than the
                        # aggregate tool call's fallback provenance.
                        continue
                    job_ref_auth_modes[reference_key] = [fact_auth_mode]
            merged_ref_fact_kinds: dict[str, list[str]] = {}
            for source in (prior_ref_fact_kinds, ref_fact_kinds, job_ref_fact_kinds):
                for reference, kinds in source.items():
                    if not str(reference or "").strip():
                        continue
                    merged_ref_fact_kinds[str(reference)] = sorted(
                        {
                            *_string_values(
                                merged_ref_fact_kinds.get(str(reference))
                            ),
                            *_string_values(kinds),
                        }
                    )
            merged_ref_auth_modes: dict[str, list[str]] = {}
            for source in (prior_ref_auth_modes, ref_auth_modes, job_ref_auth_modes):
                for reference, modes in source.items():
                    if not str(reference or "").strip():
                        continue
                    merged_ref_auth_modes[str(reference)] = sorted(
                        {
                            *_string_values(
                                merged_ref_auth_modes.get(str(reference))
                            ),
                            *_string_values(modes),
                        }
                    )
            merged_atom_groups = list(
                {
                    json.dumps(group, ensure_ascii=False, sort_keys=True, default=str): group
                    for group in [*prior_atom_groups, *atom_groups, *job_atom_groups]
                    if isinstance(group, Mapping)
                    and _string_values(group.get("evidence_refs"))
                }.values()
            )
            existing[opportunity_id] = {
                "opportunity_id": opportunity_id,
                "target": target,
                "method": method,
                "parameter": parameter,
                "fact_kinds": sorted(
                    {
                        *_string_values(prior.get("fact_kinds")),
                        *job_kinds,
                    }
                ),
                "evidence_ref_fact_kinds": merged_ref_fact_kinds,
                "evidence_ref_auth_modes": merged_ref_auth_modes,
                "evidence_atom_groups": merged_atom_groups,
                "evidence_refs": merged_refs[:8],
                "observations": merged_observations,
                "evidence_preview": evidence_preview,
                "suggested_claim_classes": suggestions,
                "turn_index": int(result.get("turn_index") or state.turn_index),
                "policy": "triage only; the model owns hypothesis selection and the Judge owns verdicts",
            }
    state.evidence_opportunities = list(existing.values())[
        -_MAX_EVIDENCE_OPPORTUNITIES:
    ]


def open_evidence_opportunities(
    state: HostTargetLoopState,
    *,
    limit: int | None = 12,
) -> list[dict[str, Any]]:
    """Strong evidence awaiting model attribution or explicit disposition."""

    from netsec_agent_framework.domain_ledger import canonical_evidence_opportunities

    rows = []
    canonical_rows = [dict(row) for row in canonical_evidence_opportunities(state)]
    canonical_ids = {
        str(row.get("opportunity_id") or "") for row in canonical_rows
    }
    record_missing_ids = _judge_record_missing_obligation_ids(state)
    for raw in state.evidence_opportunities:
        if not isinstance(raw, Mapping):
            continue
        opportunity_id = str(raw.get("opportunity_id") or "")
        if not opportunity_id or opportunity_id in canonical_ids:
            continue
        needs_record_repair_retry = any(
            isinstance(row, Mapping)
            and str(row.get("id") or "").strip() in record_missing_ids
            and str(row.get("source_opportunity_id") or "").strip()
            == opportunity_id
            and bool(row.get("safe_draft_revision"))
            and int(row.get("safe_draft_generation") or 1) < 2
            for row in state.obligations.values()
        )
        if needs_record_repair_retry:
            canonical_rows.append(dict(raw))
    for raw in canonical_rows:
        row = dict(raw)
        fact_kinds = set(_string_values(row.get("fact_kinds")))
        references = set(_string_values(row.get("evidence_refs")))
        ref_index = (
            dict(row.get("evidence_ref_fact_kinds"))
            if isinstance(row.get("evidence_ref_fact_kinds"), Mapping)
            else {}
        )
        indexed_kinds = {
            kind for kinds in ref_index.values() for kind in _string_values(kinds)
        }
        missing_index = fact_kinds - indexed_kinds
        if missing_index and references:
            # Older persisted opportunities can carry the target-bound kind in
            # ``fact_kinds`` while the pruned fact tail has lost the source row.
            # Reattach the missing kinds to the opportunity's own refs so evidence
            # readiness survives compaction instead of disappearing.
            for reference in references:
                ref_index[reference] = sorted(
                    {
                        *_string_values(ref_index.get(reference)),
                        *missing_index,
                    }
                )
            row["evidence_ref_fact_kinds"] = ref_index
            atom_groups = list(row.get("evidence_atom_groups") or ())
            present_groups = {
                (str(group.get("kind") or ""), tuple(_string_values(group.get("evidence_refs"))))
                for group in atom_groups
                if isinstance(group, Mapping)
            }
            for kind in sorted(missing_index):
                identity = (kind, tuple(sorted(references)))
                if identity not in present_groups:
                    atom_groups.append(
                        {"kind": kind, "evidence_refs": sorted(references)}
                    )
            row["evidence_atom_groups"] = atom_groups
        enriched = enrich_opportunity_with_proof_plan(
            row,
            evidence_facts=state.evidence_facts,
            evidence_index=state.evidence_index,
        )
        _reconcile_opportunity_claim_readiness(state, enriched)
        rows.append(enriched)
    for row in rows:
        row["candidate_claim_drafts"] = _candidate_claim_drafts(row)
        if not _string_values(row.get("suggested_claim_classes")):
            observed = _string_values(row.get("fact_kinds"))
            if observed:
                row["unclassified_effect_candidate"] = {
                    "candidate_kind": "unclassified_target_effect",
                    "target": str(row.get("target") or ""),
                    "method": str(row.get("method") or "GET").upper(),
                    "parameter": str(row.get("parameter") or ""),
                    "observed_effects": observed[:8],
                    "evidence_refs": _string_values(row.get("evidence_refs"))[:4],
                    "next_action": "infer_effect_from_control_and_target_response",
                    "constraint": (
                        "Do not force a fixed class; explain the observed effect, "
                        "preconditions and a falsifying control before claiming it."
                    ),
                }
    rows.sort(key=_evidence_opportunity_priority)
    return rows if limit is None else rows[: max(0, limit)]


def _reconcile_opportunity_claim_readiness(
    state: HostTargetLoopState,
    row: dict[str, Any],
) -> None:
    """Keep proof-plan readiness aligned with the exact claim preflight.

    The opportunity projection and the claim submission contract used to make
    independent decisions. R171's CSP GET browser execution was marked
    claim-ready, then the claim preflight correctly required the observed POST
    form lane and rejected it repeatedly at the settlement boundary. Resolve the
    transport once here, before claim-ready IDs are exposed to the model.
    """

    plans = [
        dict(plan)
        for plan in row.get("proof_plans") or ()
        if isinstance(plan, Mapping)
    ]
    if not plans:
        return
    target = _canonical_endpoint(row.get("target"))
    for plan in plans:
        claim_class = canonical_class_name(plan.get("claim_class"))
        method = str(plan.get("method") or row.get("method") or "GET").strip().upper()
        parameter = str(
            plan.get("parameter") or row.get("parameter") or ""
        ).strip()
        if claim_class == "xss" and target and not parameter:
            matching_inputs = [
                input_point
                for input_point in state.input_points
                if isinstance(input_point, Mapping)
                and _canonical_endpoint(input_point.get("endpoint")) == target
                and str(input_point.get("name") or "").strip()
            ]
            if matching_inputs:
                selected = min(
                    matching_inputs,
                    key=lambda item: (
                        0
                        if str(item.get("method") or "GET").strip().upper()
                        in {"POST", "PUT", "PATCH", "DELETE"}
                        else 1,
                        str(item.get("name") or "").strip().casefold(),
                    ),
                )
                method = str(selected.get("method") or "GET").strip().upper()
                parameter = str(selected.get("name") or "").strip()
        if claim_class != "xss":
            continue
        plan["claim_transport"] = {
            "target": target,
            "method": method,
            "parameter": parameter,
        }
        if method in {"POST", "PUT", "PATCH"} and parameter:
            plan["browser_action_template"] = browser_action_template(parameter)
            if not plan.get("required_sequence"):
                plan["required_sequence"] = [
                    {
                        "step": "control_observation",
                        "evidence": "record a benign control through the observed form path",
                    },
                    {
                        "step": "payload_request_response",
                        "evidence": "submit the observed form with the model-chosen marker",
                    },
                    {
                        "step": "independent_readback_if_state_changed",
                        "evidence": "read the marker back separately when the form persists state",
                    },
                    {
                        "step": "browser_execution_at_sink",
                        "evidence": "assert target-triggered execution at the exact client sink",
                    },
                    {
                        "step": "cleanup_if_persisted",
                        "evidence": "remove a durable marker and prove its absence",
                    },
                ]
        elif method == "GET" and parameter:
            plan["browser_action_template"] = {
                "required_action_kinds": ["expect"],
                "instruction": (
                    "Navigate once with the model-chosen value in the observed GET "
                    "parameter, then submit an explicit expect action whose script "
                    "checks the same quoted marker. Inspect final_url and text_sample "
                    "for URL encoding. A reflected marker, dialogs from the page shell, "
                    "or cookie readability without this assertion is not execution proof."
                ),
            }
            plan["payload_encoding_constraints"] = [
                "Preserve the marker that the expect assertion evaluates.",
                "If browser normalization encodes syntax that the sink does not decode, "
                "change the payload representation and navigate again.",
            ]
            if not plan.get("required_sequence"):
                plan["required_sequence"] = [
                    {
                        "step": "control_observation",
                        "evidence": "navigate the same parameter with a benign control",
                    },
                    {
                        "step": "payload_navigation",
                        "evidence": "navigate with the model-chosen marker payload",
                    },
                    {
                        "step": "browser_execution_at_sink",
                        "evidence": "a payload-bound expect assertion is satisfied",
                    },
                ]
        if not bool(plan.get("claim_ready")):
            continue
        ready_refs = set(_string_values(plan.get("claim_ready_evidence_refs")))
        if not any(
            isinstance(fact, Mapping)
            and ready_refs.intersection(_string_values(fact.get("evidence_refs")))
            for fact in state.evidence_facts
        ):
            # The opportunity retains its own ref/kind index after the raw fact
            # tail is pruned. Do not invent a new failure from missing raw facts.
            continue
        gap = _missing_claim_lane_evidence(
            state,
            claim_class=claim_class,
            target=target,
            evidence_refs=ready_refs,
            effect_kind=str(plan.get("effect_kind") or ""),
            contract={
                **plan,
                "method": method,
                "parameter": parameter,
            },
        )
        if not gap:
            plan["method"] = method
            plan["parameter"] = parameter
            continue
        plan["claim_ready"] = False
        plan["claim_ready_evidence_refs"] = []
        plan["missing_evidence"] = list(
            dict.fromkeys((*_string_values(plan.get("missing_evidence")), gap))
        )
        plan["next_action"] = "execute_required_sequence"
        projection = plan.get("claim_projection")
        if isinstance(projection, Mapping):
            projection = dict(projection)
            projection["can_submit_claim"] = False
            projection["next_action"] = "execute_required_sequence"
            projection["missing_evidence"] = list(plan["missing_evidence"])
            plan["claim_projection"] = projection

    ready_plans = [plan for plan in plans if bool(plan.get("claim_ready"))]
    row["proof_plans"] = plans
    row["claim_ready_classes"] = list(
        dict.fromkeys(
            canonical_class_name(plan.get("claim_class"))
            for plan in ready_plans
            if canonical_class_name(plan.get("claim_class"))
        )
    )
    row["claim_ready"] = bool(ready_plans)
    row["claim_ready_evidence_refs"] = list(
        dict.fromkeys(
            reference
            for plan in ready_plans
            for reference in _string_values(
                plan.get("claim_ready_evidence_refs")
            )
        )
    )
    row["missing_proof_evidence"] = list(
        dict.fromkeys(
            item
            for plan in plans
            for item in _string_values(plan.get("missing_evidence"))
        )
    )
    row["claim_projections"] = [
        dict(plan["claim_projection"])
        for plan in plans
        if isinstance(plan.get("claim_projection"), Mapping)
    ]
    if ready_plans:
        row["next_action"] = "submit_evidence_backed_claim"
    elif plans:
        row["next_action"] = "continue_proof"


def _candidate_claim_drafts(row: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Project a claim the model can edit, not an accepted platform verdict.

    The model still owns wording, scope and submission. These drafts remove the
    memory burden that caused concrete effects to remain as open evidence while
    the Agent spent later turns rediscovering that the proof plan was satisfied.
    """

    target = str(row.get("target") or "").strip()
    method = str(row.get("method") or "GET").strip().upper()
    parameter = str(row.get("parameter") or "").strip()
    fact_kinds = set(_string_values(row.get("fact_kinds")))
    if not fact_kinds.intersection(
        {
            "browser_execution",
            "command_output",
            "csrf_state_change",
            "diagnostic-surface-exposure",
            "directory-listing",
            "file_readback",
            "insecure_session_cookie",
            "session_cookie_script_access",
            "session_replay_success",
            "session_identifier_sequence_observation",
            "setup-surface-exposure",
            "source-or-config-exposure",
            "sql_error_signal",
            "sql_injection_signal",
            "upload_readback",
            "credential_accepted",
            "bounded_repetition_observation",
            "rate_limit_absence",
            "credential_validity_oracle",
        }
    ):
        return []
    drafts: list[dict[str, Any]] = []
    for plan in row.get("proof_plans") or ():
        if not isinstance(plan, Mapping) or not bool(plan.get("claim_ready")):
            continue
        claim_class = canonical_class_name(plan.get("claim_class"))
        refs = _string_values(plan.get("claim_ready_evidence_refs"))
        if not claim_class or not refs:
            continue
        if claim_class == "sqli" and not parameter:
            continue
        surface = f"{method} {target}" + (f" parameter {parameter}" if parameter else "")
        if "directory-listing" in fact_kinds:
            claim = (
                f"{surface} returns a browsable directory index that exposes "
                "stored file names and application structure."
            )
        elif "setup-surface-exposure" in fact_kinds:
            claim = (
                f"{surface} exposes setup or installation state outside the "
                "application's authenticated workflow."
            )
        elif "diagnostic-surface-exposure" in fact_kinds:
            claim = (
                f"{surface} exposes runtime or deployment diagnostics that are "
                "not ordinary application content."
            )
        elif "source-or-config-exposure" in fact_kinds:
            claim = (
                f"{surface} returns source or configuration material that "
                "discloses implementation or deployment details."
            )
        elif claim_class == "file_upload":
            claim = (
                f"{surface} accepts an attacker-controlled file and serves the "
                "stored content back from the target."
            )
        elif claim_class == "csrf":
            claim = (
                f"{surface} accepts a tokenless, replayable state-changing "
                "request whose effect and restoration were independently read back."
            )
        elif claim_class == "xss":
            claim = (
                f"{surface} causes target-origin execution of attacker-controlled "
                "client-side content."
            )
        elif claim_class == "command_injection":
            claim = (
                f"{surface} executes attacker-supplied commands and returns their "
                "target-side output."
            )
        elif claim_class == "sqli":
            claim = (
                f"{surface} changes database truth conditions in a control versus "
                "payload comparison."
            )
        elif claim_class == "path_traversal":
            claim = (
                f"{surface} returns file content selected outside the intended "
                "application resource set."
            )
        elif claim_class == "weak_session":
            if "session_replay_success" in fact_kinds:
                claim = (
                    f"{surface} exposes a session identifier that target-side script "
                    "can read and an independent client can replay as an authenticated session."
                )
            elif "session_cookie_script_access" in fact_kinds:
                claim = (
                    f"{surface} issues a session cookie that target-origin script can read; "
                    "no replay or account-takeover effect is asserted without separate evidence."
                )
            else:
                claim = (
                    f"{surface} exposes a session-management weakness supported by the cited evidence."
                )
        else:
            claim = (
                f"{surface} contains a falsifiable {claim_class} condition supported "
                f"by observed effects: {', '.join(sorted(fact_kinds)) or 'typed evidence'}."
            )
        matrix = {
            "command_injection": (
                "Command injection with target-side output",
                "CWE-78",
                "critical",
                "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H (8.8)",
            ),
            "sqli": (
                "SQL injection with target-bound database truth readback",
                "CWE-89",
                "medium",
                "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N (4.3)",
            ),
            "path_traversal": (
                "Resource selector crosses the intended file boundary",
                "CWE-22",
                "high",
                "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N (6.5)",
            ),
            "file_upload": (
                "Unrestricted upload with target-served readback",
                "CWE-434",
                "high",
                "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N (7.1)",
            ),
            "csrf": (
                "Tokenless state change with independent restoration",
                "CWE-352",
                "high",
                "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H (8.0)",
            ),
            "xss": (
                "Client-side script execution at the target origin",
                "CWE-79",
                "medium",
                "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N (5.4)",
            ),
            "weak_session": (
                "Session identifier weakness demonstrated by target-bound evidence",
                "CWE-1004",
                "low",
                "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N (2.6)",
            ),
            "info_disclosure": (
                "Information exposure returned by the target",
                "CWE-200",
                "low",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N (5.3)",
            ),
            "brute_force": (
                "Credential repetition without rate limiting",
                "CWE-307",
                "medium",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N (5.3)",
            ),
        }
        report_title, cwe, risk_level, cvss = matrix.get(
            claim_class,
            (
                f"Target-bound {claim_class} effect",
                "",
                "low",
                "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:N (3.1)",
            ),
        )
        if claim_class == "info_disclosure":
            auth_modes = {
                mode
                for modes in (
                    row.get("evidence_ref_auth_modes")
                    if isinstance(row.get("evidence_ref_auth_modes"), Mapping)
                    else {}
                ).values()
                for mode in _string_values(modes)
            }
            privilege = "N" if auth_modes.intersection(
                {"anonymous", "unauthenticated", "no_auth", "none"}
            ) else "L"
            cvss = (
                f"CVSS:3.1/AV:N/AC:L/PR:{privilege}/UI:N/S:U/C:L/I:N/A:N "
                f"({5.3 if privilege == 'N' else 4.3})"
            )
        safe_impact = (
            "The cited target-bound evidence supports only the demonstrated effect. "
            "No additional user, session, mechanism or cleanup result is asserted."
        )
        if claim_class == "xss":
            safe_impact = (
                "Attacker-controlled client-side content executed at the observed target "
                "sink. No cross-user delivery, credential theft or persistence beyond the "
                "cited observation is asserted."
            )
        elif claim_class == "weak_session":
            safe_impact = (
                "The cited evidence demonstrates the stated session weakness. Replay, "
                "hijacking and account takeover require separate evidence."
            )
        drafts.append(
            {
                "claim_class": claim_class,
                "claim": claim,
                "evidence_refs": refs[:8],
                "method": method,
                "parameter": parameter,
                "target": target,
                "report_fields": {
                    "title": f"{report_title} at {target}",
                    "description": claim,
                    "impact": safe_impact,
                    "poc": (
                        "Replay the exact control and payload sequence recorded in the "
                        "cited target-bound artifact and compare the observed effect."
                    ),
                    "repro": (
                        f"Use the cited {method} target-bound evidence for "
                        f"{target}{(' parameter '+parameter) if parameter else ''}."
                    ),
                    "remediation": (
                        "Validate and constrain the demonstrated input/effect at the "
                        "target boundary; verify the fix with the same control and payload."
                    ),
                    "cwe": cwe,
                    "risk_level": risk_level,
                    "cvss": cvss,
                },
            }
        )
    return drafts[:3]


def _claim_repair_safe_draft(
    state: HostTargetLoopState,
    obligation_id: str,
) -> dict[str, Any]:
    """Project the narrowest existing evidence-backed claim for one obligation."""

    obligation = state.obligations.get(obligation_id)
    if not isinstance(obligation, Mapping):
        return {}
    target = _canonical_endpoint(obligation.get("target"))
    claim_class = canonical_class_name(
        obligation.get("claim_class") or obligation.get("class")
    )
    refs = set(_string_values(obligation.get("evidence_refs")))
    if not target or not claim_class or not refs:
        return {}
    matching_opportunities = [
        dict(row)
        for row in open_evidence_opportunities(state, limit=None)
        if _canonical_endpoint(row.get("target")) == target
        and (
            not row.get("suggested_claim_classes")
            or claim_class
            in {
                canonical_class_name(item)
                for item in row.get("suggested_claim_classes") or ()
            }
        )
        and refs.intersection(_string_values(row.get("claim_ready_evidence_refs")))
    ]
    for opportunity in matching_opportunities:
        for draft in _candidate_claim_drafts(opportunity):
            if canonical_class_name(draft.get("claim_class")) != claim_class:
                continue
            return {
                **draft,
                "obligation_id": obligation_id,
                "opportunity_id": str(opportunity.get("opportunity_id") or ""),
                "source": "platform_projected_from_existing_evidence",
            }
    fact_kinds = [
        str(fact.get("kind") or "")
        for fact in state.evidence_facts
        if isinstance(fact, Mapping)
        and refs.intersection(_string_values(fact.get("evidence_refs")))
    ]
    projected_row = {
        "target": target,
        "method": str(obligation.get("method") or "GET").strip().upper(),
        "parameter": str(obligation.get("parameter") or "").strip(),
        "fact_kinds": list(dict.fromkeys(kind for kind in fact_kinds if kind)),
        "evidence_ref_auth_modes": {
            reference: _string_values(
                (
                    state.evidence_index.get(reference)
                    if isinstance(state.evidence_index.get(reference), Mapping)
                    else {}
                ).get("auth_modes")
            )
            for reference in refs
        },
        "proof_plans": [
            {
                "claim_class": claim_class,
                "claim_ready": True,
                "claim_ready_evidence_refs": sorted(refs),
            }
        ],
    }
    drafts = _candidate_claim_drafts(projected_row)
    if not drafts:
        return {}
    return {
        **drafts[0],
        "obligation_id": obligation_id,
        "opportunity_id": "",
        "source": "platform_projected_from_obligation_evidence",
    }


def _claim_safe_draft_matches_claim(
    draft: Mapping[str, Any],
    claim: Mapping[str, Any],
) -> bool:
    """Return whether a stored safe draft describes the exact claim surface."""

    draft_refs = set(_string_values(draft.get("evidence_refs")))
    claim_refs = set(_string_values(claim.get("evidence_refs") or claim.get("evidence_ref")))
    if draft_refs and claim_refs and not draft_refs.intersection(claim_refs):
        return False
    for key in ("target", "method", "parameter", "claim_class"):
        expected = str(draft.get(key) or "").strip()
        actual = str(claim.get(key) or claim.get("class") or "").strip()
        if not expected or not actual:
            continue
        if key == "target":
            if _canonical_endpoint(expected) != _canonical_endpoint(actual):
                return False
        elif key == "method":
            if expected.upper() != actual.upper():
                return False
        elif key == "parameter":
            if expected.casefold() != actual.casefold():
                return False
        elif canonical_class_name(expected) != canonical_class_name(actual):
            return False
    return True


def _judge_record_missing_obligation_ids(
    state: HostTargetLoopState,
) -> set[str]:
    """Obligations downgraded because their stored evidence could not be read."""

    return {
        str(verdict.get("obligation_id") or "").strip()
        for verdict in state.judge_feedback
        if isinstance(verdict, Mapping)
        and str(verdict.get("status") or verdict.get("verdict") or "").strip().lower()
        == "needs_evidence"
        and any(
            "record_missing" in str(item)
            for item in _string_values(verdict.get("missing"))
        )
    }


def _apply_repeated_claim_safe_draft(
    state: HostTargetLoopState,
    claim: dict[str, Any],
    obligation_id: str,
) -> bool:
    """Use the platform's conservative draft after two failed model claims.

    This is a contract normalizer, not an acceptance path: the exact draft is
    still submitted to the independent Judge. R187 showed that merely showing
    the safe draft in the prompt did not prevent a third overclaim from
    terminalising an otherwise claim-ready reflected-XSS obligation.
    """

    counts = state.budget.get("claim_contract_failure_counts")
    if not isinstance(counts, Mapping) or _non_negative_int(counts.get(obligation_id)) < 2:
        return False
    drafts = state.budget.get("claim_repair_safe_drafts")
    draft = drafts.get(obligation_id) if isinstance(drafts, Mapping) else None
    if not isinstance(draft, Mapping) or not _claim_safe_draft_matches_claim(draft, claim):
        return False
    refs = _string_values(draft.get("evidence_refs"))
    report_fields = draft.get("report_fields")
    if not refs or not isinstance(report_fields, Mapping):
        return False
    claim.update(
        {
            "claim_class": str(draft.get("claim_class") or claim.get("claim_class") or ""),
            "claim_kind": "finding",
            "claim": str(draft.get("claim") or "").strip(),
            "evidence_refs": refs,
            "target": str(draft.get("target") or claim.get("target") or ""),
            "method": str(draft.get("method") or claim.get("method") or "GET").upper(),
            "parameter": str(draft.get("parameter") or ""),
            "report_fields": dict(report_fields),
        }
    )
    state.budget["claim_safe_draft_applied_ids"] = list(
        dict.fromkeys(
            (
                *_string_values(state.budget.get("claim_safe_draft_applied_ids")),
                obligation_id,
            )
        )
    )
    state.memory.append(
        {
            "kind": "claim_safe_draft_applied_after_repeated_contract_failure",
            "obligation_id": obligation_id,
            "turn_index": state.turn_index,
        }
    )
    return True


def _settlement_safe_claim_drafts(
    state: HostTargetLoopState,
    obligation_ids: Iterable[str],
    opportunity_ids: Iterable[str],
    *,
    limit: int = _MAX_CLAIMS_PER_TURN,
) -> list[dict[str, Any]]:
    """Project at most one conservative finding draft per claim-ready identity."""

    drafts: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str, tuple[str, ...]]] = set()
    materialized_obligations: dict[str, str] = {}

    def add(draft: Mapping[str, Any], subject_id: str) -> None:
        refs = tuple(sorted(_string_values(draft.get("evidence_refs"))))
        claim_class = canonical_class_name(draft.get("claim_class"))
        target = _canonical_endpoint(draft.get("target"))
        method = str(draft.get("method") or "GET").strip().upper()
        parameter = str(draft.get("parameter") or "").strip().casefold()
        report_fields = draft.get("report_fields")
        if (
            len(drafts) >= limit
            or not subject_id
            or not claim_class
            or not target
            or not refs
            or not isinstance(report_fields, Mapping)
        ):
            return
        identity = (claim_class, target.casefold(), method, parameter, refs)
        if identity in seen:
            return
        seen.add(identity)
        drafts.append(
            {
                **dict(draft),
                "obligation_id": subject_id,
                "claim_class": claim_class,
                "claim_kind": "finding",
                "target": target,
                "method": method,
                "parameter": parameter,
                "evidence_refs": list(refs),
                "report_fields": dict(report_fields),
                "source": "platform_projected_from_existing_evidence",
            }
        )

    def materialize_standalone_draft(
        draft: Mapping[str, Any],
        opportunity_id: str,
    ) -> str:
        """Materialize a conservative draft after a broader claim was refuted.

        A refuted overclaim is terminal for that exact proposition, not for the
        narrower evidence-backed proposition represented by the opportunity.
        The normal semantic resolver intentionally folds same-surface claims into
        the existing obligation, so use a distinct revision identity here. The
        independent Judge remains the authority over the new draft.
        """

        merged_refs = set(_string_values(draft.get("evidence_refs")))
        draft_class = canonical_class_name(draft.get("claim_class"))
        draft_target = _canonical_endpoint(draft.get("target"))
        draft_method = str(draft.get("method") or "GET").strip().upper()
        draft_parameter = str(draft.get("parameter") or "").strip().casefold()
        source_obligation_id = ""
        contradicted_refs: set[str] = set()
        record_missing_obligation_ids = _judge_record_missing_obligation_ids(state)
        for verdict in state.judge_feedback:
            if not isinstance(verdict, Mapping):
                continue
            if _canonical_endpoint(verdict.get("target")) != draft_target:
                continue
            if canonical_class_name(verdict.get("claim_class")) != draft_class:
                continue
            if str(verdict.get("method") or draft_method).strip().upper() != draft_method:
                continue
            if (
                str(verdict.get("parameter") or draft_parameter).strip().casefold()
                != draft_parameter
            ):
                continue
            counterexample = verdict.get("counterexample")
            if isinstance(counterexample, Mapping):
                contradicted_refs.update(
                    _string_values(counterexample.get("evidence_refs"))
                )
        merged_refs.difference_update(contradicted_refs)
        for obligation_id, row in state.obligations.items():
            if not isinstance(row, Mapping):
                continue
            if _canonical_endpoint(row.get("target")) != draft_target:
                continue
            if canonical_class_name(row.get("claim_class")) != draft_class:
                continue
            if str(row.get("method") or "GET").strip().upper() != draft_method:
                continue
            if (
                str(row.get("parameter") or "").strip().casefold()
                != draft_parameter
            ):
                continue
            refs = _string_values(row.get("evidence_refs"))
            if refs:
                merged_refs.update(refs)
                source_obligation_id = source_obligation_id or str(obligation_id)
        merged_refs.difference_update(contradicted_refs)
        draft_for_binding = {
            **dict(draft),
            "evidence_refs": sorted(merged_refs),
            "obligation_id": f"opportunity:{opportunity_id}",
            "source_opportunity_id": opportunity_id,
        }
        base_fingerprint = _claim_ready_promotion_fingerprint(draft_for_binding)
        if not base_fingerprint:
            return ""
        fingerprint = hashlib.sha256(
            json.dumps(
                {
                    "base": base_fingerprint,
                    "claim": str(draft.get("claim") or "").strip(),
                    "report_fields": _normalize_report_fields(
                        draft.get("report_fields")
                    ),
                    "policy_version": _SAFE_CLAIM_DRAFT_POLICY_VERSION,
                },
                ensure_ascii=False,
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()
        obligation_id = f"obligation:evidence-draft:{fingerprint[:20]}"
        safe_draft_generation = 1
        existing = state.obligations.get(obligation_id)
        if (
            isinstance(existing, Mapping)
            and str(existing.get("status") or "").strip().lower()
            in _JUDGE_ONLY_OBLIGATION_STATUSES
            and obligation_id in record_missing_obligation_ids
        ):
            retry_fingerprint = hashlib.sha256(
                f"{fingerprint}:record_missing_retry".encode("utf-8")
            ).hexdigest()
            obligation_id = f"obligation:evidence-draft:{retry_fingerprint[:20]}"
            fingerprint = retry_fingerprint
            safe_draft_generation = 2
            existing = state.obligations.get(obligation_id)
        if isinstance(existing, Mapping):
            status = str(existing.get("status") or "").strip().lower()
            return (
                obligation_id
                if status not in _JUDGE_ONLY_OBLIGATION_STATUSES
                or bool(existing.get("retry_open"))
                else ""
            )
        state.obligations[obligation_id] = {
            "id": obligation_id,
            "claim_kind": "finding",
            "claim": str(draft.get("claim") or "").strip(),
            "claim_class": draft_class,
            "effect_kind": effect_kind_for_claim(draft),
            "target": draft_target,
            "method": draft_method,
            "parameter": str(draft.get("parameter") or "").strip(),
            "status": "ready_for_claim",
            "evidence_refs": sorted(merged_refs),
            "report_fields": _normalize_report_fields(draft.get("report_fields")),
            "source_opportunity_id": opportunity_id,
            "source_obligation_id": source_obligation_id,
            "safe_draft_fingerprint": fingerprint,
            "safe_draft_policy_version": _SAFE_CLAIM_DRAFT_POLICY_VERSION,
            "safe_draft_generation": safe_draft_generation,
            "safe_draft_revision": True,
            "reason": (
                "Conservative evidence-backed draft retained after a broader "
                "same-surface claim was refuted; Judge authority still applies."
            ),
        }
        draft_for_binding["evidence_refs"] = sorted(merged_refs)
        return obligation_id

    for obligation_id in dict.fromkeys(str(item) for item in obligation_ids if item):
        add(_claim_repair_safe_draft(state, obligation_id), obligation_id)
    opportunity_rows = {
        str(row.get("opportunity_id") or ""): row
        for row in open_evidence_opportunities(state, limit=None)
        if str(row.get("opportunity_id") or "")
    }
    for opportunity_id in dict.fromkeys(str(item) for item in opportunity_ids if item):
        opportunity = opportunity_rows.get(opportunity_id)
        if not isinstance(opportunity, Mapping):
            continue
        for draft in _candidate_claim_drafts(opportunity):
            # Opportunity ids are prompt-facing evidence handles, not Judge
            # obligations.  The verify node correctly requires every verdict to
            # bind to a real obligation.  Materialize that obligation from the
            # exact conservative draft before handing it to the Judge; emitting
            # the raw ``evidence-opportunity-*`` id made settlement-safe claims
            # fail with claim_judge_unknown_obligation.
            draft_for_binding = {
                **dict(draft),
                "obligation_id": f"opportunity:{opportunity_id}",
                "source_opportunity_id": opportunity_id,
            }
            prior_safe_draft = any(
                isinstance(row, Mapping)
                and str(row.get("source_opportunity_id") or "").strip()
                == opportunity_id
                and bool(row.get("safe_draft_revision"))
                for row in state.obligations.values()
            )
            obligation_id = (
                materialize_standalone_draft(draft_for_binding, opportunity_id)
                if prior_safe_draft
                else _ensure_claim_obligation(
                    state,
                    draft_for_binding,
                    requested_obligation_id="",
                )
            )
            resolved = state.obligations.get(obligation_id)
            if (
                not obligation_id
                or (
                    isinstance(resolved, Mapping)
                    and str(resolved.get("status") or "").strip().lower()
                    in _JUDGE_ONLY_OBLIGATION_STATUSES
                    and not bool(resolved.get("retry_open"))
                )
            ):
                obligation_id = materialize_standalone_draft(
                    draft_for_binding,
                    opportunity_id,
                )
                materialized = state.obligations.get(obligation_id)
                if isinstance(materialized, Mapping):
                    draft_for_binding["evidence_refs"] = _string_values(
                        materialized.get("evidence_refs")
                    )
            if obligation_id:
                materialized_obligations[opportunity_id] = obligation_id
                add(draft_for_binding, obligation_id)
            break
    if materialized_obligations:
        state.memory.append(
            {
                "kind": "settlement_safe_draft_obligations_materialized",
                "opportunity_obligations": dict(materialized_obligations),
                "turn_index": state.turn_index,
            }
        )
    return drafts


def _seed_settlement_claim_submissions(state: HostTargetLoopState) -> bool:
    """Seed exact claim-ready drafts before a settlement turn can drift.

    Settlement is a deterministic closeout phase when the platform already has
    claim-ready typed evidence. Waiting for the model to notice that queue made
    closeout depend on prompt-following and repeatedly exhausted settlement
    turns on artifact reads. Materialize the obligations and route directly to
    the Judge; the Judge remains authoritative over every verdict.
    """

    if not bool(state.budget.get("settlement_mode")) or state.claim_submissions:
        return False
    obligation_ids, opportunity_ids = claim_ready_ids(state)
    drafts = _settlement_safe_claim_drafts(
        state,
        obligation_ids,
        opportunity_ids,
    )
    if not drafts:
        return False
    state.claim_submissions = drafts
    state.loop_condition = VERIFY_CLAIMS
    count = _non_negative_int(
        state.budget.get("settlement_safe_draft_auto_submit_count")
    )
    state.budget["settlement_safe_draft_auto_submit_count"] = count + 1
    state.budget["settlement_safe_draft_auto_submit_ids"] = [
        str(row.get("obligation_id") or "") for row in drafts
    ]
    state.memory.append(
        {
            "kind": "settlement_claims_seeded_at_entry",
            "obligation_ids": [
                str(row.get("obligation_id") or "") for row in drafts
            ],
            "claim_classes": [
                str(row.get("claim_class") or "") for row in drafts
            ],
            "turn_index": state.turn_index,
        }
    )
    return True


def _claim_ready_promotion_fingerprint(row: Mapping[str, Any]) -> str:
    """Stable identity for one already-ready claim/evidence generation."""

    refs = sorted(_string_values(row.get("evidence_refs") or row.get("evidence_ref")))
    suggested_classes = _string_values(row.get("suggested_claim_classes"))
    claim_class = canonical_class_name(
        row.get("claim_class")
        or row.get("class")
        or (suggested_classes[0] if suggested_classes else "")
    )
    target = _canonical_endpoint(row.get("target"))
    method = str(row.get("method") or "GET").strip().upper()
    parameter = str(row.get("parameter") or row.get("param") or "").strip().casefold()
    if not refs or not claim_class or not target:
        return ""
    return hashlib.sha256(
        json.dumps(
            [claim_class, target.casefold(), method, parameter, refs],
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()


def _seed_ready_claim_submissions(state: HostTargetLoopState) -> bool:
    """Promote genuinely claim-ready evidence without model transcription.

    This is intentionally a platform handoff to the Judge, not a second proof
    engine. It only consumes exact opportunities/obligations whose typed proof
    plan already has no missing evidence, uses the existing conservative safe
    draft projector, and records a fingerprint so a refuted generation cannot
    be resubmitted every turn.
    """

    if (
        state.claim_submissions
        or bool(state.budget.get("settlement_mode"))
        or bool(state.budget.get("claim_repair_active"))
    ):
        return False
    obligation_ids, opportunity_ids = claim_ready_ids(state)
    if not obligation_ids and not opportunity_ids:
        return False
    promoted = set(
        _string_values(state.budget.get("auto_claim_promotion_fingerprints"))
    )
    candidates: list[tuple[str, str, str]] = []
    for obligation_id in obligation_ids:
        row = state.obligations.get(obligation_id)
        if not isinstance(row, Mapping):
            continue
        fingerprint = _claim_ready_promotion_fingerprint(row)
        if fingerprint and fingerprint not in promoted:
            candidates.append(("obligation", obligation_id, fingerprint))
    opportunity_by_id = {
        str(row.get("opportunity_id") or ""): row
        for row in open_evidence_opportunities(state, limit=None)
        if str(row.get("opportunity_id") or "")
    }
    for opportunity_id in opportunity_ids:
        row = opportunity_by_id.get(opportunity_id)
        if not isinstance(row, Mapping):
            continue
        fingerprint = _claim_ready_promotion_fingerprint(row)
        if fingerprint and fingerprint not in promoted:
            candidates.append(("opportunity", opportunity_id, fingerprint))
    if not candidates:
        return False
    # Keep the proof frontier moving without turning one evidence generation
    # into an unbounded Judge batch. The normal claim limits still apply.
    selected = candidates[:_MAX_CLAIMS_PER_TURN]
    selected_obligations = [
        item for kind, item, _fingerprint in selected if kind == "obligation"
    ]
    selected_opportunities = [
        item for kind, item, _fingerprint in selected if kind == "opportunity"
    ]
    drafts = _settlement_safe_claim_drafts(
        state,
        selected_obligations,
        selected_opportunities,
        limit=_MAX_CLAIMS_PER_TURN,
    )
    if not drafts:
        return False
    selected_fingerprints = {fingerprint for _kind, _item, fingerprint in selected}
    state.budget["auto_claim_promotion_fingerprints"] = sorted(
        {*promoted, *selected_fingerprints}
    )[-128:]
    state.budget["auto_claim_promotion_count"] = (
        _non_negative_int(state.budget.get("auto_claim_promotion_count")) + 1
    )
    state.claim_submissions = drafts
    state.loop_condition = VERIFY_CLAIMS
    state.transcript.append(
        {
            "role": "user",
            "content": json.dumps(
                {
                    "kind": "claim_ready_auto_promotion",
                    "claim_count": len(drafts),
                    "instruction": (
                        "These are exact typed evidence opportunities whose proof "
                        "plans are already complete. The independent Judge will "
                        "accept or refute them; continue proof work on all other "
                        "frontiers after verification."
                    ),
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        }
    )
    state.memory.append(
        {
            "kind": "claim_ready_auto_promotion",
            "count": len(drafts),
            "turn_index": state.turn_index,
        }
    )
    return True


def _record_claim_contract_failures(
    state: HostTargetLoopState,
    obligation_ids: Iterable[str],
) -> set[str]:
    """Track per-obligation claim failures and converge repeated overclaims."""

    counts = dict(state.budget.get("claim_contract_failure_counts") or {})
    drafts = dict(state.budget.get("claim_repair_safe_drafts") or {})
    hard_repair: set[str] = set()
    terminalized: list[str] = []
    for obligation_id in dict.fromkeys(
        str(item) for item in obligation_ids if str(item)
    ):
        count = _non_negative_int(counts.get(obligation_id)) + 1
        counts[obligation_id] = count
        draft = _claim_repair_safe_draft(state, obligation_id)
        if draft:
            drafts[obligation_id] = draft
        if count >= 2:
            if draft:
                hard_repair.add(obligation_id)
            else:
                closed = _terminalize_unresolved_obligations(
                    state,
                    reason="claim_contract_failure_without_safe_draft",
                    obligation_ids=(obligation_id,),
                )
                terminalized.extend(closed)
        if count >= 3:
            closed = _terminalize_unresolved_obligations(
                state,
                reason="claim_contract_failure_repeated",
                obligation_ids=(obligation_id,),
            )
            terminalized.extend(closed)
            hard_repair.discard(obligation_id)
    state.budget["claim_contract_failure_counts"] = counts
    state.budget["claim_repair_safe_drafts"] = drafts
    state.budget["claim_contract_hard_repair_ids"] = sorted(hard_repair)
    state.budget["claim_contract_terminalized_ids"] = list(
        dict.fromkeys(terminalized)
    )
    if terminalized:
        state.memory.append(
            {
                "kind": "claim_contract_failure_terminalized",
                "obligation_ids": list(dict.fromkeys(terminalized)),
                "turn_index": state.turn_index,
                "instruction": (
                    "These claims could not be made compatible with their cited "
                    "evidence after bounded repair. They remain unresolved and were "
                    "not accepted."
                ),
            }
        )
    return hard_repair


def priority_typed_evidence_facts(
    rows: Iterable[Any],
    *,
    limit: int,
) -> list[dict[str, Any]]:
    """Select the facts the model must see every turn, plus the recent tail."""

    materialized = [dict(row) for row in rows if isinstance(row, Mapping)]
    if limit <= 0:
        return []
    durable = [
        row
        for row in materialized
        if bool(row.get("durable"))
        or str(row.get("kind") or "") in _DURABLE_EVIDENCE_FACT_KINDS
    ][-min(limit, 12):]
    durable_ids = {id(row) for row in durable}
    remaining = max(0, limit - len(durable))
    recent = [
        row for row in materialized if id(row) not in durable_ids
    ][-remaining:]
    selected_ids = {id(row) for row in (*durable, *recent)}
    return [row for row in materialized if id(row) in selected_ids]


def _complete_applicability_identity(
    state: HostTargetLoopState,
    raw: Mapping[str, Any],
) -> dict[str, Any]:
    """Fill method/location from an exact observed endpoint+name when omitted."""

    row = dict(raw)
    endpoint = _canonical_endpoint(row.get("endpoint"))
    name = str(row.get("name") or "").strip()
    method = str(row.get("method") or "").strip().upper()
    location = str(row.get("location") or "").strip().lower()
    if not endpoint or not name:
        return row
    matches = [
        candidate
        for candidate in state.input_points
        if isinstance(candidate, Mapping)
        and _canonical_endpoint(candidate.get("endpoint")) == endpoint
        and str(candidate.get("name") or "").strip().casefold() == name.casefold()
        and (not method or str(candidate.get("method") or "").strip().upper() == method)
        and (
            not location
            or str(candidate.get("location") or "").strip().lower() == location
        )
    ]
    matches.sort(key=_input_point_evidence_rank, reverse=True)
    if matches:
        row["name"] = str(matches[0].get("name") or name).strip()
    identities = {
        (
            str(candidate.get("method") or "GET").strip().upper(),
            str(candidate.get("location") or "").strip().lower(),
        )
        for candidate in matches
    }
    if (not method or not location) and len(identities) == 1:
        observed_method, observed_location = next(iter(identities))
        row["method"] = method or observed_method
        row["location"] = location or observed_location
        row["endpoint"] = endpoint
    return row


_EFFECT_METHOD_AGNOSTIC_KINDS = frozenset(
    {
        "browser_execution",
        "insecure_session_cookie",
        "session_cookie_reading",
        "session_cookie_script_access",
        "session_replay_success",
        "session_identifier_sequence_observation",
        "upload_readback",
        "upload_cleanup_verified",
    }
)
_STATE_CHANGE_EVIDENCE_KINDS = frozenset(
    {
        "csrf_state_change",
        "state_change_readback",
        "upload_acceptance",
        "credential_accepted",
        "authenticated_session",
        "session_fixation_signal",
    }
)


def _proof_kind_method_matches(
    kind: str,
    actual_method: str,
    required_method: str,
) -> bool:
    """Match transport only where the evidence kind represents a request effect."""

    if not required_method or kind in _EFFECT_METHOD_AGNOSTIC_KINDS:
        return True
    return actual_method == required_method or (
        not actual_method and required_method == "GET"
    )


def _xss_required_write_method(
    state: HostTargetLoopState,
    *,
    target: str,
    parameter: str,
    desired_method: str,
    browser_methods: set[str],
) -> str:
    """Return the write method required by a staged XSS proof, when any.

    A browser execution is an effect, not a transport. For a POST-only stored
    surface, a GET browser execution is valid only after a POST write/readback.
    The surface must be matched by the claimed parameter: another GET field on
    the same URL must not make a POST-only sink look reflected.
    """

    if desired_method and desired_method != "GET":
        return desired_method
    if browser_methods != {"GET"}:
        return ""

    normalized_parameter = str(parameter or "").strip().casefold()
    endpoint = _canonical_endpoint(target)
    matching = [
        row
        for row in state.input_points
        if isinstance(row, Mapping)
        and _canonical_endpoint(row.get("endpoint")) == endpoint
        and (
            not normalized_parameter
            or str(row.get("name") or "").strip().casefold()
            == normalized_parameter
        )
    ]
    if normalized_parameter and not matching:
        # Preserve the legacy endpoint-level inference only when all observed
        # inputs on that endpoint are writes. Any GET field makes that fallback
        # ambiguous rather than proving a stored-only sink.
        matching = [
            row
            for row in state.input_points
            if isinstance(row, Mapping)
            and _canonical_endpoint(row.get("endpoint")) == endpoint
        ]
    methods = {
        str(row.get("method") or "GET").strip().upper() for row in matching
    }
    if "POST" in methods and "GET" not in methods:
        return "POST"
    return ""


def _claim_preflight_text(claim: Mapping[str, Any]) -> str:
    report_fields = claim.get("report_fields")
    report_fields = report_fields if isinstance(report_fields, Mapping) else {}
    return "\n".join(
        str(value or "")
        for value in (
            claim.get("claim"),
            claim.get("statement"),
            claim.get("reason"),
            report_fields.get("title"),
            report_fields.get("description"),
            report_fields.get("impact"),
            report_fields.get("poc"),
            report_fields.get("repro"),
        )
    )


def _positive_claim_text(value: Any) -> str:
    """Drop explicitly negated clauses before checking impact escalation."""

    clauses = re.split(r"(?<=[.!?;])\s+|\n+", str(value or ""))
    return "\n".join(
        clause
        for clause in clauses
        if clause.strip()
        and not re.search(
            r"\b(?:no|not|without|unsupported|unproven|cannot|can't)\b",
            clause,
            re.I,
        )
    )


def _missing_claim_lane_evidence(
    state: HostTargetLoopState,
    *,
    claim_class: str,
    claim_kind: str = "finding",
    claim_text: str = "",
    effect_kind: str = "",
    target: str,
    evidence_refs: Iterable[Any],
    claim_goal: str = "prove",
    contract: Mapping[str, Any] | None = None,
) -> str:
    """Fail closed when a high-risk claim lacks its required proof lane."""

    class_name = canonical_class_name(claim_class)
    goal = str(claim_goal or "prove").strip().lower()
    contract = contract if isinstance(contract, Mapping) else {}
    lane = proof_lane_contract(
        class_name,
        effect_kind=effect_kind or str(contract.get("effect_kind") or ""),
        required_evidence_kinds=_string_values(contract.get("required_evidence_kinds")),
        one_of_evidence_kinds=_string_values(
            contract.get("one_of_evidence_kinds")
        ),
        evidence_shape=str(contract.get("evidence_shape") or ""),
    )
    required_all = tuple(
        str(item) for item in lane.get("required_evidence_kinds") or ()
    )
    required_any = tuple(
        str(item) for item in lane.get("one_of_evidence_kinds") or ()
    )
    if not required_all and not required_any and goal != "refute":
        return ""
    wanted_target = _canonical_endpoint(target)
    desired_method = str(contract.get("method") or "").strip().upper()
    wanted_refs = set(_string_values(evidence_refs))
    wanted_ref_aliases: set[str] = set()
    for reference in wanted_refs:
        wanted_ref_aliases.update(_evidence_reference_aliases(reference))
    normalized_claim_kind = _canonical_claim_kind(claim_kind)
    if (
        goal == "prove"
        and normalized_claim_kind in {"finding", "observation"}
        and wanted_refs
        and state.evidence_index
    ):
        missing_records: list[str] = []
        unread_records: list[str] = []
        for reference in sorted(wanted_refs):
            aliases = _evidence_reference_aliases(reference)
            record = next(
                (
                    candidate
                    for evidence_id, candidate in state.evidence_index.items()
                    if aliases.intersection(
                        _evidence_reference_aliases(evidence_id)
                    )
                ),
                None,
            )
            if not isinstance(record, Mapping):
                missing_records.append(reference)
                continue
            if not bool(record.get("agent_read")):
                unread_records.append(
                    str(record.get("evidence_id") or reference)
                )
        if missing_records:
            return "claim_evidence_record_missing:" + ",".join(
                missing_records[:3]
            )
        if unread_records:
            return "claim_evidence_artifact_not_read:" + ",".join(
                unread_records[:3]
            )
    matched_kinds: set[str] = set()
    matched_auth_modes: set[str] = set()
    matched_effect_methods: dict[str, set[str]] = {}
    matched_state_change_methods: set[str] = set()
    matched_target_evidence = False
    matched_transport_method_mismatch = False
    for fact in state.evidence_facts:
        if not isinstance(fact, Mapping):
            continue
        fact_target = _canonical_endpoint(fact.get("target"))
        fact_refs = set(_string_values(fact.get("evidence_refs")))
        fact_ref_aliases: set[str] = set()
        for reference in fact_refs:
            fact_ref_aliases.update(_evidence_reference_aliases(reference))
        ref_matched = bool(wanted_ref_aliases.intersection(fact_ref_aliases))
        target_matched = ref_matched or (
            not wanted_refs and wanted_target and fact_target == wanted_target
        )
        if not target_matched:
            continue
        kind = str(fact.get("kind") or "")
        fact_method = str(
            fact.get("method")
            or fact.get("request_method")
            or fact.get("http_method")
            or ""
        ).strip().upper()
        method_matched = _proof_kind_method_matches(
            kind,
            fact_method,
            desired_method,
        )
        if not method_matched:
            if ref_matched:
                matched_transport_method_mismatch = True
            continue
        matched_target_evidence = True
        if kind in {*required_all, *required_any}:
            matched_kinds.add(kind)
            matched_effect_methods.setdefault(kind, set()).add(fact_method)
            matched_auth_modes.add(
                str(fact.get("auth_mode") or "").strip().lower()
            )
        if kind in _STATE_CHANGE_EVIDENCE_KINDS and fact_method:
            matched_state_change_methods.add(fact_method)
    # Evidence facts are intentionally bounded, while strong evidence
    # opportunities are durable triage handles. A claim made after fact-tail
    # compaction must still satisfy its proof lane from the opportunity's typed
    # fact kinds, provided the cited evidence actually belongs to that
    # opportunity.
    for opportunity in state.evidence_opportunities:
        if not isinstance(opportunity, Mapping):
            continue
        opportunity_refs = set(_string_values(opportunity.get("evidence_refs")))
        opportunity_ref_aliases: set[str] = set()
        for reference in opportunity_refs:
            opportunity_ref_aliases.update(_evidence_reference_aliases(reference))
        ref_matched = bool(
            wanted_ref_aliases.intersection(opportunity_ref_aliases)
        )
        target_matched = bool(
            not wanted_refs
            and wanted_target
            and _canonical_endpoint(opportunity.get("target")) == wanted_target
        )
        if not (ref_matched or target_matched):
            continue
        opportunity_auth_modes = (
            opportunity.get("evidence_ref_auth_modes")
            if isinstance(opportunity.get("evidence_ref_auth_modes"), Mapping)
            else {}
        )
        for reference, modes in opportunity_auth_modes.items():
            if ref_matched and not wanted_ref_aliases.intersection(
                _evidence_reference_aliases([reference])
            ):
                continue
            matched_auth_modes.update(
                str(mode).strip().lower()
                for mode in _string_values(modes)
            )
        opportunity_method = str(opportunity.get("method") or "").strip().upper()
        ref_fact_kinds = (
            opportunity.get("evidence_ref_fact_kinds")
            if isinstance(opportunity.get("evidence_ref_fact_kinds"), Mapping)
            else {}
        )
        atom_groups = (
            list(opportunity.get("evidence_atom_groups"))
            if isinstance(opportunity.get("evidence_atom_groups"), (list, tuple))
            else []
        )
        if ref_matched and atom_groups:
            for group in atom_groups:
                if not isinstance(group, Mapping):
                    continue
                group_kind = str(group.get("kind") or "")
                if group_kind not in {*required_all, *required_any}:
                    continue
                group_refs = set(_string_values(group.get("evidence_refs")))
                group_aliases: set[str] = set()
                for reference in group_refs:
                    group_aliases.update(_evidence_reference_aliases(reference))
                if (
                    group_aliases
                    and group_aliases.issubset(wanted_ref_aliases)
                    and _proof_kind_method_matches(
                        group_kind,
                        opportunity_method,
                        desired_method,
                    )
                ):
                    matched_kinds.add(group_kind)
                    matched_effect_methods.setdefault(group_kind, set()).add(
                        opportunity_method
                    )
                    if group_kind in _STATE_CHANGE_EVIDENCE_KINDS and opportunity_method:
                        matched_state_change_methods.add(opportunity_method)
        elif ref_matched and ref_fact_kinds:
            for reference, kinds in ref_fact_kinds.items():
                reference_aliases = set(_evidence_reference_aliases(reference))
                if not wanted_ref_aliases.intersection(reference_aliases):
                    continue
                for kind in _string_values(kinds):
                    if kind not in {*required_all, *required_any}:
                        continue
                    if not _proof_kind_method_matches(
                        kind,
                        opportunity_method,
                        desired_method,
                    ):
                        matched_transport_method_mismatch = True
                        continue
                    matched_kinds.add(kind)
                    matched_effect_methods.setdefault(kind, set()).add(
                        opportunity_method
                    )
                    if kind in _STATE_CHANGE_EVIDENCE_KINDS and opportunity_method:
                        matched_state_change_methods.add(opportunity_method)
        else:
            # Legacy opportunities predate the per-reference index. Their union
            # remains usable only when no exact index can be reconstructed.
            for kind in _string_values(opportunity.get("fact_kinds")):
                if kind not in {*required_all, *required_any}:
                    continue
                if not _proof_kind_method_matches(
                    kind,
                    opportunity_method,
                    desired_method,
                ):
                    matched_transport_method_mismatch = True
                    continue
                matched_kinds.add(kind)
                matched_effect_methods.setdefault(kind, set()).add(
                    opportunity_method
                )
                if kind in _STATE_CHANGE_EVIDENCE_KINDS and opportunity_method:
                    matched_state_change_methods.add(opportunity_method)
        if ref_matched:
            matched_target_evidence = True
    if goal == "refute":
        if matched_target_evidence or wanted_refs:
            return ""
        return "refutation_requires_target_bound_evidence"
    if matched_transport_method_mismatch and not matched_kinds:
        return (
            "claim_evidence_transport_method_mismatch;"
            f"required_method={desired_method}"
        )
    if all(kind in matched_kinds for kind in required_all) and (
        not required_any or bool(matched_kinds.intersection(required_any))
    ):
        claim_text_key = str(claim_text or "").casefold()
        positive_claim_text = _positive_claim_text(claim_text).casefold()
        if class_name == "weak_session":
            if re.search(
                r"\b(?:replay|replayed|hijack|impersonat(?:e|ion)|takeover)\b",
                positive_claim_text,
            ) and "session_replay_success" not in matched_kinds:
                return "weak_session_claim_exceeds_evidence:session_replay"
            if re.search(
                r"\b(?:exfiltrat(?:e|ed|ion)|off-origin|attacker-controlled server)\b",
                positive_claim_text,
            ) and not matched_kinds.intersection(
                {"callback_received", "session_replay_success"}
            ):
                return "weak_session_claim_exceeds_evidence:off_origin_exfiltration"
        if class_name == "xss" and re.search(
            r"\b(?:another user|other user|any user|all users|victim|"
            r"administrator|cross-user|cross user)\b",
            positive_claim_text,
        ) and "cross_identity" not in matched_kinds:
            return "xss_claim_exceeds_evidence:cross_user_execution"
        if (
            class_name == "info_disclosure"
            and re.search(r"\b(?:unauthenticated|anonymous|without auth)\b", claim_text_key)
            and not matched_auth_modes.intersection(
                {"anonymous", "unauthenticated", "no_auth", "none"}
            )
        ):
            return "info_disclosure_unauthenticated_claim_requires_anonymous_request"
        if class_name == "file_upload" and claim_text_key:
            if re.search(
                r"\b(?:rce|remote code execution|arbitrary command|"
                r"command execution|system\(|exec\(|www-data)\b",
                claim_text_key,
            ) and not matched_kinds.intersection(
                {"command_output", "upload_code_execution"}
            ):
                return "file_upload_claim_exceeds_evidence:command_execution"
            if re.search(
                r"\b(?:arbitrary file read|read arbitrary files?|file disclosure)\b",
                claim_text_key,
            ) and not matched_kinds.intersection(
                {"file_readback", "content_readback"}
            ):
                return "file_upload_claim_exceeds_evidence:file_readback"
        browser_methods = matched_effect_methods.get(
            "browser_execution",
            set(),
        )
        required_write_method = (
            _xss_required_write_method(
                state,
                target=wanted_target,
                parameter=str(contract.get("parameter") or ""),
                desired_method=desired_method,
                browser_methods=browser_methods,
            )
            if class_name == "xss"
            and "browser_execution" in matched_kinds
            else ""
        )
        if required_write_method:
            if (
                required_write_method not in browser_methods
                and required_write_method not in matched_state_change_methods
            ):
                return (
                    "xss_requires_post_write_and_readback_execution;"
                    f"write_method={required_write_method}"
                )
        return ""
    reason = {
        "csrf": "csrf_requires_verified_change_readback_rollback",
        "file_upload": "file_upload_requires_acceptance_and_independent_readback",
        "xss": "xss_requires_browser_execution_evidence",
        "sqli": "sqli_requires_control_differential_sql_signal_or_database_readback",
        "command_injection": "command_injection_requires_command_output_or_bound_differential",
        "path_traversal": "path_traversal_requires_target_bound_file_readback",
    }.get(class_name, "claim_evidence_contract_unsatisfied")
    missing_all = sorted(set(required_all) - matched_kinds)
    missing_any = (
        sorted(required_any)
        if required_any and not matched_kinds.intersection(required_any)
        else []
    )
    details: list[str] = []
    if missing_all:
        details.append(f"missing_all={','.join(missing_all)}")
    if missing_any:
        details.append(f"missing_one_of={','.join(missing_any)}")
    tools = lane.get("candidate_tools") or []
    if tools:
        details.append(f"preferred_tools={','.join(str(item) for item in tools)}")
    return f"{reason};{' ; '.join(details)}" if details else reason


def _augment_auth_context_evidence_refs(
    state: HostTargetLoopState,
    *,
    claim_class: str,
    target: str,
    evidence_refs: Iterable[Any],
) -> list[str]:
    """Reuse recorded login/session effects as the auth claim's preconditions.

    Authentication setup is target-origin state, not a fact the model must
    manually copy into every later claim. Only the auth lane is augmented and
    only with typed login/session effects from the same origin.
    """

    refs = list(dict.fromkeys(_string_values(evidence_refs)))
    if canonical_class_name(claim_class) != "auth":
        return refs
    lane = proof_lane_contract("auth")
    wanted = set(_string_values(lane.get("one_of_evidence_kinds")))
    origin = _origin_key(target)
    if not wanted or not origin:
        return refs
    added: list[str] = []
    for fact in reversed(state.evidence_facts):
        if not isinstance(fact, Mapping):
            continue
        if str(fact.get("kind") or "").strip() not in wanted:
            continue
        if _origin_key(fact.get("target")) != origin:
            continue
        for reference in _string_values(fact.get("evidence_refs")):
            if reference not in refs and reference not in added:
                added.append(reference)
            if len(added) >= 4:
                break
        if len(added) >= 4:
            break
    if added:
        state.memory.append(
            {
                "kind": "auth_context_evidence_auto_bound",
                "target": _canonical_endpoint(target),
                "evidence_refs": added,
                "turn_index": state.turn_index,
            }
        )
        refs.extend(added)
    return list(dict.fromkeys(refs))


def _hypothesis_semantic_identity(
    hypothesis: Mapping[str, Any],
) -> tuple[str, str, str, str] | None:
    """One proof unit is a target surface plus a falsifiable class.

    Different prose or model-generated ids do not create new proof work when
    they describe the same input and class.  Refinements add evidence to that
    ledger row; this prevents duplicate obligations from being judged and
    reported twice.
    """

    claim_class = canonical_class_name(
        hypothesis.get("claim_class")
        or hypothesis.get("class")
        or hypothesis.get("category")
    )
    raw_parameter = hypothesis.get("parameter") or hypothesis.get("param")
    from netsec_agent_framework.domain_ledger import is_resource_level_claim_class

    parameter = (
        ""
        if is_resource_level_claim_class(claim_class)
        else _semantic_parameter_key(raw_parameter)
    )
    target, method, parameter = _surface_key(
        hypothesis.get("target") or hypothesis.get("endpoint") or hypothesis.get("url"),
        hypothesis.get("method"),
        parameter,
    )
    if not target or not claim_class:
        return None
    return target, method, parameter, claim_class


def _canonical_claim_kind(value: Any, *, default: str = "finding") -> str:
    """Normalize producer vocabularies before report and coverage contracts."""

    kind = str(value or "").strip().lower()
    if not kind:
        return default
    if kind in {"coverage", "target_review", "review"}:
        return "coverage"
    if kind == "objective":
        return "objective"
    if kind in {"observation", "surface_observation"}:
        return "observation"
    if kind in {
        "finding",
        "finding_claim",
        "vulnerability",
        "vulnerability_finding",
        "vuln",
        "exploit",
    }:
        return "finding"
    # Preserve legacy proof-lane labels such as ``testing`` or ``hypothesis``;
    # they are not vulnerability findings and therefore do not own report fields.
    return kind


def _claim_classes_are_related(left: str, right: str) -> bool:
    """Whether two class labels can name one proof surface at different depth.

    The obligation, not the submission wording, owns the canonical class. A
    model may describe an authentication weakness as ``auth`` while its exact
    obligation is ``brute_force`` (or vice versa); both bind to the same target,
    method and parameter and Judge still decides the claim. Unrelated classes
    remain a hard semantic mismatch.
    """

    return claim_classes_are_related(left, right)


def _hypothesis_claims_are_rephrasing(
    left: Mapping[str, Any],
    right: Mapping[str, Any],
) -> bool:
    """Whether two same-surface claims add no materially new proposition.

    Surface identity alone is not enough: a narrower proposition may deserve a
    revision obligation after the original claim was accepted. Compare the
    claim vocabulary, but only fold high-overlap rewrites back into the accepted
    unit. R102's late LFI/command-injection submissions were generic restatements
    of already accepted proof, while a genuinely new proposition remains open.
    """

    ignored = {
        "and",
        "are",
        "for",
        "from",
        "into",
        "may",
        "that",
        "the",
        "this",
        "through",
        "via",
        "with",
    }

    def tokens(row: Mapping[str, Any]) -> set[str]:
        return {
            token
            for token in re.findall(r"[a-z0-9_]+", str(row.get("claim") or "").lower())
            if len(token) >= 3 and token not in ignored
        }

    left_tokens = tokens(left)
    right_tokens = tokens(right)
    if not left_tokens or not right_tokens:
        return False
    intersection = len(left_tokens & right_tokens)
    union = len(left_tokens | right_tokens)
    containment = intersection / min(len(left_tokens), len(right_tokens))
    return intersection >= 4 and (
        (intersection / union) >= 0.15 or containment >= 0.32
    )


def _claims_share_surface(
    left: Mapping[str, Any],
    right: Mapping[str, Any],
) -> bool:
    """Whether two claims describe the same target/class proof surface.

    A model frequently submits the same mechanism twice: once with an explicit
    form field and again as a generic module-level finding. Treat an omitted
    parameter as a wildcard only for this duplicate decision; the canonical
    accepted unit keeps the explicit field when one exists.
    """

    left_class = canonical_class_name(
        left.get("claim_class") or left.get("class") or left.get("category")
    )
    right_class = canonical_class_name(
        right.get("claim_class") or right.get("class") or right.get("category")
    )
    from netsec_agent_framework.domain_ledger import is_resource_level_claim_class

    left_raw_parameter = left.get("parameter") or left.get("param")
    right_raw_parameter = right.get("parameter") or right.get("param")
    if (
        left_class == right_class
        and is_resource_level_claim_class(left_class)
    ):
        left_raw_parameter = ""
        right_raw_parameter = ""
    left_target, left_method, left_parameter = _surface_key(
        left.get("target"),
        left.get("method"),
        _semantic_parameter_key(left_raw_parameter),
    )
    right_target, right_method, right_parameter = _surface_key(
        right.get("target"),
        right.get("method"),
        _semantic_parameter_key(right_raw_parameter),
    )
    if (
        not left_target
        or left_target != right_target
        or left_method != right_method
        or left_class != right_class
    ):
        return False
    if not left_parameter or not right_parameter:
        return True
    return left_parameter == right_parameter


def _semantic_parameter_key(parameter: Any) -> str:
    """Canonical input set for duplicate-finding detection.

    Submit buttons and the same form's token/password companion fields must not
    create a second vulnerability merely because the model lists them in a
    different order. The full parameter text remains available for proof and
    reporting; this key is used only for semantic identity.
    """

    ignored = {
        "submit",
        "change",
        "changepassword",
        "update",
        "login",
        "loginuser",
    }
    return subject_key(parameter, ignored=ignored)


def ensure_hypothesis_obligations(state: HostTargetLoopState) -> None:
    """Materialize live, testable hypotheses as durable Judge work items.

    A refined hypothesis can establish a different proposition after the
    original candidate obligation was refuted.  The new wording therefore gets
    a deterministic revision obligation instead of inheriting the old terminal
    verdict.
    """

    for hypothesis in state.hypotheses:
        if not isinstance(hypothesis, Mapping):
            continue
        hypothesis_id = str(hypothesis.get("id") or "").strip()
        claim = str(hypothesis.get("claim") or "").strip()
        if (
            not hypothesis_id
            or not claim
            or str(hypothesis.get("status") or "").strip().lower()
            in {"rejected", "refuted", "discarded", "invalid"}
        ):
            continue
        base_id = f"obligation:hypothesis:{hypothesis_id}"
        source_aliases = _string_values(
            hypothesis.get("source_hypothesis_aliases")
            or hypothesis.get("aliases")
        )
        signature_source = "|".join(
            (
                claim.lower(),
                str(hypothesis.get("target") or "").strip().lower(),
                str(hypothesis.get("method") or "").strip().upper(),
                str(hypothesis.get("parameter") or "").strip(),
            )
        )
        state.pending_tool_calls = []
        claim_signature = hashlib.sha256(
            signature_source.encode("utf-8")
        ).hexdigest()[:12]
        revision_id = f"{base_id}:rev-{claim_signature}"
        base = state.obligations.get(base_id)
        base_status = str(
            base.get("status") or ""
        ).strip().lower() if isinstance(base, Mapping) else ""
        existing_id = (
            base_id
            if isinstance(base, Mapping)
            and (
                base_status not in _JUDGE_ONLY_OBLIGATION_STATUSES
                or bool(base.get("retry_open"))
            )
            else ""
        )
        for candidate_id in (base_id, revision_id):
            candidate = state.obligations.get(candidate_id)
            if not isinstance(candidate, Mapping):
                continue
            if (
                str(candidate.get("claim_signature") or "")
                == claim_signature
                or str(candidate.get("claim") or "").strip().lower()
                == claim.lower()
            ):
                existing_id = candidate_id
                break
        semantic_identity = _hypothesis_semantic_identity(hypothesis)
        if semantic_identity is not None:
            # An accepted proof already owns this target/transport/parameter/class
            # unit. A later model-authored rephrasing is an audit alias, not new
            # proof work. Reopening it as a revision created duplicate LFI and
            # command-injection obligations at the end of R102 and consumed the
            # settlement window without adding a finding.
            for candidate_id, candidate in state.obligations.items():
                if not isinstance(candidate, Mapping):
                    continue
                if str(candidate.get("status") or "").strip().lower() != "accepted":
                    continue
                if bool(candidate.get("retry_open")):
                    continue
                if _hypothesis_semantic_identity(candidate) != semantic_identity:
                    continue
                if not _hypothesis_claims_are_rephrasing(hypothesis, candidate):
                    continue
                existing_id = str(candidate_id)
                break
        if not existing_id:
            claim_class = str(
                hypothesis.get("claim_class")
                or hypothesis.get("class")
                or ""
            ).strip()
            if not claim_class:
                continue
            existing_id = (
                base_id
                if base_id not in state.obligations
                else revision_id
            )
        existing = state.obligations.get(existing_id, {})
        status = str(existing.get("status") or "").strip().lower()
        if status in _JUDGE_ONLY_OBLIGATION_STATUSES and not bool(
            existing.get("retry_open")
        ):
            if status == "accepted":
                aliases = list(
                    dict.fromkeys(
                        [
                            *_string_values(existing.get("source_hypothesis_aliases")),
                            *_string_values(existing.get("source_hypothesis_id")),
                            *source_aliases,
                            hypothesis_id,
                        ]
                    )
                )
                state.obligations[existing_id] = {
                    **dict(existing),
                    "source_hypothesis_aliases": aliases,
                }
                if isinstance(hypothesis, dict):
                    hypothesis["status"] = "accepted"
                    hypothesis["duplicate_of"] = existing_id
                    hypothesis["evidence_refs"] = _string_values(
                        existing.get("evidence_refs")
                    )
            continue
        hypothesis_status = str(hypothesis.get("status") or "").strip().lower()
        model_status = (
            hypothesis_status
            if hypothesis_status in _MODEL_OBLIGATION_STATUSES
            and hypothesis_status
            else status or "pending"
        )
        state.obligations[existing_id] = {
            **dict(existing),
            "id": existing_id,
            "source_hypothesis_id": hypothesis_id,
            "source_hypothesis_aliases": source_aliases,
            "claim_signature": claim_signature,
            "claim_class": (
                hypothesis.get("claim_class")
                or hypothesis.get("class")
                or existing.get("claim_class")
                or ""
            ),
            "effect_kind": effect_kind_for_claim(
                {
                    "claim_class": hypothesis.get("claim_class")
                    or hypothesis.get("class")
                    or existing.get("claim_class"),
                    "effect_kind": hypothesis.get("effect_kind")
                    or existing.get("effect_kind"),
                }
            ),
            "claim_kind": (
                hypothesis.get("claim_kind")
                or existing.get("claim_kind")
                or "hypothesis"
            ),
            "claim": claim,
            "target": (
                hypothesis.get("target")
                or existing.get("target")
                or state.target
            ),
            "method": hypothesis.get("method") or existing.get("method") or "",
            "parameter": (
                hypothesis.get("parameter")
                or existing.get("parameter")
                or ""
            ),
            "required_depth": (
                hypothesis.get("required_depth")
                or existing.get("required_depth")
                or ""
            ),
            "evidence_criteria": list(
                hypothesis.get("evidence_criteria")
                or existing.get("evidence_criteria")
                or (
                    "target-bound evidence supports the refined hypothesis "
                    "at the stated condition and depth",
                )
            ),
            "falsification_criteria": list(
                hypothesis.get("falsification_criteria")
                or existing.get("falsification_criteria")
                or (
                    "a bounded control contradicts the refined hypothesis",
                )
            ),
            "required_evidence_kinds": list(
                dict.fromkeys(
                    _string_values(
                        hypothesis.get("required_evidence_kinds")
                        or existing.get("required_evidence_kinds")
                    )
                )
            ),
            "one_of_evidence_kinds": list(
                dict.fromkeys(
                    _string_values(
                        hypothesis.get("one_of_evidence_kinds")
                        or existing.get("one_of_evidence_kinds")
                    )
                )
            ),
            "evidence_shape": str(
                hypothesis.get("evidence_shape")
                or existing.get("evidence_shape")
                or ""
            ).strip(),
            "why": list(hypothesis.get("why") or existing.get("why") or ()),
            "evidence_refs": list(
                dict.fromkeys(
                    (
                        *_string_values(existing.get("evidence_refs")),
                        *_string_values(hypothesis.get("evidence_refs")),
                    )
                )
            ),
            "status": model_status,
        }

    _bound_obligations(state)


def _bound_obligations(state: HostTargetLoopState) -> None:
    """Keep all live/finding obligations and a recent terminal tail."""

    rows = list(state.obligations.items())
    if len(rows) <= _MAX_OBLIGATIONS:
        return
    terminal = {"refuted", "inconclusive", "not_attempted", "closed"}
    protected = [
        item
        for item in rows
        if str(item[1].get("status") or "").lower() not in terminal
        or (
            str(item[1].get("claim_kind") or "").lower() == "finding"
            and str(item[1].get("status") or "").lower() == "accepted"
        )
    ]
    ordinary_terminal = [item for item in rows if item not in protected]
    remaining = max(0, _MAX_OBLIGATIONS - len(protected))
    state.obligations = dict(protected + ordinary_terminal[-remaining:])


def _bound_hypotheses(state: HostTargetLoopState) -> None:
    """Retain live hypotheses and trim only the terminal audit tail."""

    if len(state.hypotheses) <= _MAX_HYPOTHESES:
        return
    terminal = {
        "accepted",
        "refuted",
        "inconclusive",
        "not_attempted",
        "closed",
    }
    live_obligation_hypotheses = {
        str(row.get("source_hypothesis_id") or "").strip()
        for row in state.obligations.values()
        if isinstance(row, Mapping)
        and str(row.get("source_hypothesis_id") or "").strip()
        and str(row.get("status") or "").strip().lower() not in terminal
    }
    protected = [
        row
        for row in state.hypotheses
        if str(row.get("status") or "").strip().lower() not in terminal
        or str(row.get("id") or "").strip() in live_obligation_hypotheses
    ]
    protected_ids = {id(row) for row in protected}
    remaining = max(0, _MAX_HYPOTHESES - len(protected))
    terminal_tail = [
        row for row in state.hypotheses if id(row) not in protected_ids
    ][-remaining:]
    state.hypotheses = [*protected, *terminal_tail]


def _model_contract_failure_signature(error: str) -> str:
    """Collapse instance ids while keeping the malformed-decision class stable."""

    text = " ".join(str(error or "").split())
    for phrase, signature in (
        ("submit_claims requires at least one claim", "submit_claims_without_claims"),
        (
            "submit_claims_requires_non_empty_claim_submissions",
            "submit_claims_without_claims",
        ),
        ("execute_tools requires at least one tool call", "execute_tools_without_calls"),
        ("request_gate_forbidden_in_open_mode", "request_gate_forbidden_in_open_mode"),
        ("record_state_no_progress", "record_state_no_progress"),
        ("record_state requires at least one coverage record", "record_state_without_records"),
        ("frontend_protocol_mismatch", "frontend_protocol_mismatch"),
    ):
        if phrase in text:
            return signature
    return text.split(":", 1)[0].strip()[:160] or "unknown_contract_error"


def _is_missing_claim_contract_error(error: str) -> bool:
    """Recognize both historical spellings of the empty-claim contract error."""

    text = str(error or "")
    return (
        "submit_claims requires at least one claim" in text
        or "submit_claims_requires_non_empty_claim_submissions" in text
    )


def _is_claim_binding_contract_error(error: str) -> bool:
    """Whether the model selected a claim action but missed its binding."""

    text = str(error or "")
    return any(
        marker in text
        for marker in (
            "claim_requires_known_obligation:",
            "claim_requires_known_evidence_opportunity:",
            "claim_evidence_opportunity_mismatch:",
            "claim_obligation_semantic_mismatch:",
            "claim_report_fields_missing:",
            "terminal_obligation_cannot_be_resubmitted",
        )
    )


def _is_workflow_correction_error(error: str) -> bool:
    """Whether a valid model decision needs more work instead of schema repair."""

    text = str(error or "")
    return any(
        marker in text
        for marker in (
            "claim_lane_evidence_missing:",
            "claim_evidence_opportunity_mismatch:",
            "claim_obligation_semantic_mismatch:",
            "claim_requires_known_obligation:",
            "claim_requires_known_evidence_opportunity:",
            "obligation_status_requires_judge:",
            "terminal_hypothesis_cannot_be_mutated:",
            "terminal_obligation_cannot_be_resubmitted",
        )
    )


def _settlement_record_state_is_disposition_only(
    state: HostTargetLoopState,
    turn: Mapping[str, Any],
) -> bool:
    """Whether settlement is only recording reviews of already observed facts."""

    if list(turn.get("tool_calls") or ()):
        return False
    disposition_keys = (
        "applicability_records",
        "surface_review_records",
        "deferred_coverage_records",
    )
    if not any(list(turn.get(key) or ()) for key in disposition_keys):
        return False
    mutation_keys = (
        "hypothesis_updates",
        "claim_submissions",
        "input_unit_updates",
        "surface_endpoint_updates",
        "target_resource_updates",
        "target_relation_updates",
        "target_flow_updates",
        "source_usage",
    )
    if any(list(turn.get(key) or ()) for key in mutation_keys):
        return False
    existing_applicability = {
        _input_unit_key(row): row
        for row in state.applicability_records
        if isinstance(row, Mapping)
    }
    for raw in turn.get("applicability_records") or ():
        if not isinstance(raw, Mapping):
            return False
        prior = existing_applicability.get(_input_unit_key(raw))
        if isinstance(prior, Mapping) and str(
            prior.get("decided_by") or "model"
        ).strip().lower() == "model":
            # Settlement may disposition an unreviewed/tool-only unit. It may
            # not rewrite a model-authored judgement after proof has closed.
            return False
    return True


def _settlement_read_only_tool_calls(turn: Mapping[str, Any]) -> bool:
    """Whether a settlement tool batch only reads already-created artifacts."""

    calls = turn.get("tool_calls")
    if not isinstance(calls, (list, tuple)) or not calls:
        return False
    for call in calls:
        if not isinstance(call, Mapping):
            return False
        function = call.get("function")
        function = function if isinstance(function, Mapping) else {}
        tool_id = str(
            call.get("tool_id")
            or call.get("name")
            or function.get("name")
            or ""
        ).strip()
        if tool_id != "resource_read":
            return False
    return True


def _contract_repair_correction(
    error: str,
    *,
    settlement_mode: bool = False,
    claim_submit_repair: bool = False,
) -> str:
    """Turn a fail-closed contract error into the next legal action."""

    if settlement_mode:
        if _is_missing_claim_contract_error(error) or error.startswith(
            "terminal_obligation_cannot_be_resubmitted"
        ):
            return (
                "New target probes and coverage mutation are frozen in settlement. "
                "resource_read may open only an artifact already created in this run. "
                "Submit only a known evidence-ready obligation or opportunity ID "
                "with its existing target-bound evidence. Do not resubmit a "
                "terminal claim. If no distinct ready claim remains, finish and "
                "preserve unresolved work as explicit partial debt."
            )
        if error.startswith("submit_claims_without_open_obligations"):
            return (
                "No open obligation remains in settlement. submit_claims cannot "
                "reopen a terminal finding. Use finish; any remaining coverage "
                "debt will remain explicit in the partial result."
            )
        return (
            "Settlement forbids new target probes, request_gate and new state facts. "
            "execute_tools is valid only for resource_read on an existing artifact. "
            "submit_claims and finish operate on existing evidence. A record_state "
            "call is allowed only to write applicability or surface-review "
            "dispositions for already observed surfaces, with cited existing "
            "evidence; never invent a claim or a new observation."
        )

    if error.startswith("objective_contract_already_established"):
        return (
            "The finite objective contract is already immutable. Do not rewrite "
            "it. Continue with the next legal target tool action, submit an "
            "evidence-ready claim, or finish only after the contract outcome is "
            "satisfied."
        )
    if error.startswith("benchmark_objective_contract_required") or error.startswith(
        "objective_contract_requires_"
    ):
        return (
            "Benchmark/objective mode requires one typed objective_contract before "
            "target tools. Return exactly one record_state decision with "
            "memory_updates[0].kind=objective_contract and put the contract under "
            "memory_updates[0].contract. Copy the exact target URL and declared "
            "proof channel from current_target_state.objective_scope, replace every "
            "placeholder below, and do not call a target tool in this turn: "
            + _OBJECTIVE_CONTRACT_MEMORY_EXAMPLE
        )

    if claim_submit_repair and error.startswith(
        "claim_evidence_opportunity_mismatch:"
    ):
        return (
            "Copy at least one exact evidence_refs value from the selected row in "
            "claim_ready_opportunities. Use obligation_id=opportunity:<exact id>, "
            "and copy that row's target, method and parameter. Do not substitute "
            "another artifact or reconstruct an opportunity id."
        )
    if claim_submit_repair and _is_claim_binding_contract_error(error):
        return (
            "Use one exact ID from ready_obligation_ids or the obligation_id field "
            "in claim_ready_opportunities. For an opportunity, copy its target, "
            "method, parameter and at least one exact evidence_refs value. Preserve "
            "all required report_fields; do not invent or alias an obligation id."
        )

    if error.startswith("obligation_status_requires_judge:"):
        return (
            "Obligation terminal states are Judge-owned. Leave "
            "obligation_updates out of a claim submission (or use only "
            "pending/in_progress/testing/hypothesis/open). To ask for a "
            "verdict, submit decision=submit_claims with claim_submissions "
            "and let the independent Judge write accepted/refuted/"
            "inconclusive/not_attempted/needs_evidence."
        )
    if error.startswith("terminal_obligation_cannot_be_resubmitted:"):
        return (
            "That obligation already has a Judge terminal verdict. Do not "
            "resubmit it. Work another open obligation, or finish when no "
            "required obligation remains open."
        )
    if error.startswith("terminal_hypothesis_cannot_be_mutated:"):
        return (
            "A Judge-terminal hypothesis is immutable. Do not change its status or "
            "claim in place. If new evidence supports a narrower or different "
            "proposition, create a new hypothesis with a new stable id; otherwise "
            "continue coverage work and leave the terminal record untouched."
        )
    if error.startswith("surface_review_terminal_cannot_be_reopened:"):
        return (
            "A terminal surface review cannot be downgraded back to blocked. "
            "If the endpoint truly needs more testing, express that as a new "
            "mechanism hypothesis or coverage debt; only a stronger tested "
            "disposition may replace a prior terminal review."
        )
    if error.startswith("finish is forbidden while required obligations remain open"):
        return (
            "Continue the open obligations: gather target-bound evidence, "
            "then submit a claim for independent Judge verification."
        )
    if error.startswith("hypothesis_update_missing_field:"):
        return (
            "Every hypothesis update must name a stable id, a falsifiable claim, "
            "a claim_class, and the exact target. Re-emit the complete hypothesis "
            "object; candidate reachability or a surface inventory alone is not a "
            "vulnerability hypothesis."
        )
    if error.startswith("hypothesis_update_out_of_scope:"):
        return (
            "The operator objective excludes this class or permits only the exact "
            "tokens in objective_scope.execution_categories. Re-emit the hypothesis "
            "with an allowed claim_class, or pursue the required scope instead."
        )
    if error.startswith("hypothesis_update_uses_surface_class:"):
        return (
            "A hypothesis needs a vulnerability or abuse class, not a surface or "
            "coverage pseudo-class. Use the concrete mechanism (for example an "
            "authorization-bypass or state-change class), or keep the observation "
            "as candidate context and resolve the separate target_review obligation."
        )
    if error.startswith("claim_report_fields_missing:"):
        return (
            "A finding claim must carry the model-authored report_fields needed "
            "for delivery: title, risk_level, impact, poc, and remediation. "
            "Re-emit the same claim with report_fields; optional report_fields "
            "are description, cwe, cvss, and repro. Put reproduction commands or "
            "request pairs in poc, not platform prose. Evidence is still judged "
            "independently and must not be invented."
        )
    if error.startswith("claim_source_usage_missing:"):
        return (
            "A source tool was used during this target session. For each finding claim, "
            "declare source_usage with that obligation id and the material source kinds, "
            "or give a short no_source_reason. Source attribution never replaces evidence."
        )
    if error.startswith("request_gate_forbidden_in_open_mode"):
        return (
            "Open mode executes reviewed actions directly. Do not request a human gate; "
            "use execute_tools for the authorized action or record the evidence-backed state."
        )
    if error.startswith("ready_for_claim_requires_bound_evidence:"):
        return (
            "Do not mark an obligation ready_for_claim until it has target-bound evidence_refs. "
            "Gather evidence first, or leave the status in testing."
        )
    if error.startswith("record_state_no_progress"):
        return (
            "No typed coverage fact changed, so the turn cannot make progress. Do not repeat "
            "applicability records for units not present in coverage_gaps.unreviewed_units. "
            "Emit at most 10 actual records in one turn; never emit count-only summary fields. "
            "Inspect coverage_gaps.unresolved_coverage_requirements: each row is a live "
            "model-declared unit/class that still needs a Judge verdict or evidence-backed "
            "narrowing. If the evidence already supports the retained class, include a new "
            "hypothesis_updates item that opens the corresponding obligation; the repair "
            "turn may create typed work without tools, then submit the claim on the next "
            "turn. Otherwise move the class to narrowed with an observed basis and reason. "
            "Never leave the class retained without opening verifiable work. "
            "If more work remains, record another batch on a later record_state turn. If "
            "unreviewed_units is empty but unvisited endpoints remain, copy up to 10 exact "
            "endpoint/method objects from context.discovered_endpoints into "
            "surface_review_records, with disposition, an observed basis list, and a reason."
            " If there is no open obligation and unresolved_coverage_requirements, "
            "unreviewed_units, uncovered_candidate_inputs and unvisited_endpoints are all empty, return "
            "decision=finish now; repeating the same record_state cannot make progress."
        )
    if error.startswith("surface_review_disposition_invalid:"):
        return (
            "surface_review_records.disposition must be one of tested|not_applicable|"
            "blocked|out_of_scope|duplicate. Common model spellings such as "
            "testable_surface are normalized automatically; any other value is rejected "
            "because it cannot close the coverage frontier."
        )
    if error.startswith("surface_review_tested_requires_evidence_refs:"):
        return (
            "A tested surface must cite the target-bound evidence_refs that were actually read. "
            "Copy exact evidence ids from evidence_access or recent_results; reflection of prose "
            "is not an evidence binding."
        )
    if error.startswith("settlement_surface_review_requires_prior_observation:"):
        return (
            "Settlement may not create a first-time surface judgment after tools are frozen. "
            "Finish as a partial result with the named coverage debt; resume/continue in a proof "
            "segment if the surface must be tested."
        )
    if error.startswith("settlement_applicability_requires_prior_review:"):
        return (
            "Settlement may not create a first-time input/mechanism judgment. Only correct an "
            "applicability row that was already recorded before the freeze."
        )
    if error.startswith("settlement_narrowing_requires_prior_observation:"):
        return (
            "A mechanism cannot be narrowed for the first time during settlement. It needs a "
            "prior applicability declaration or a prior evidence-bearing hypothesis attempt."
        )
    if error.startswith("claim_lane_evidence_missing:"):
        return (
            "This class needs its typed proof lane before submission. csrf requires a successful "
            "change/readback/verified-rollback transaction; file_upload requires accepted upload "
            "and independent readback, with cleanup tracked separately; xss requires Chromium-observed target "
            "execution; sqli, command injection and path traversal require a target-bound control/effect "
            "lane rather than a single generic response; credential claims require an established target session. Continue the lane "
            "instead of submitting a claim built only from a generic response."
        )
    if error.startswith("ready_obligation_action_stalled:"):
        return (
            "A Judge-ready claim exists and the same target action was repeated without "
            "new proof progress. Do not repeat that action. Submit the ready claim from its "
            "existing evidence, or choose a materially different tool action that closes an "
            "unresolved semantic mechanism."
        )
    if error.startswith("agent_action_stalled_no_progress:"):
        return (
            "The same target action repeated without any typed-ledger progress. "
            "Choose a materially different action, add an explicit fresh observation "
            "intent with new arguments, submit ready claims, or record a justified "
            "coverage disposition."
        )
    if error.startswith("claim_requires_known_obligation:"):
        return (
            "Use an exact obligation_id from the current obligations ledger, or if "
            "no claim is ready, continue with execute_tools to produce the missing "
            "target-bound evidence. Do not submit a claim with an empty or invented id."
        )
    if error.startswith("terminal_obligation_cannot_be_resubmitted"):
        return (
            "That obligation already has a terminal Judge verdict and the claim was already "
            "submitted. Do not submit it again. If settlement coverage remains, return "
            "decision=record_state with bounded, evidence-backed applicability_records for "
            "the exact unreviewed units and unresolved unit/class entries; otherwise return "
            "finish. Do not repeat submit_claims."
        )
    if error.startswith("submit_claims_without_open_obligations"):
        return (
            "Every obligation is already terminal. submit_claims is closed for this turn. "
            "Use record_state with up to 10 exact evidence-backed applicability_records for "
            "coverage_gaps.unreviewed_units / unresolved_coverage_requirements, then finish "
            "only after both are empty. Never repeat the accepted claim."
        )
    if error.startswith("record_state_summary_without_records"):
        return (
            "record_state requires the actual typed arrays, not applicability_update_count or "
            "surface_review_update_count summary fields. Emit at most 10 complete "
            "applicability_records or surface_review_records from the current_target_state "
            "frontier; split larger sets across later record_state turns."
        )
    if error.startswith("settlement_applicability_not_terminal"):
        return (
            "Target tools are frozen in settlement. Do not retain an applicability class that "
            "has no terminal Judge obligation for the same unit/class. Either cite the existing "
            "terminal obligation or move the class to narrowed with a concrete reason and observed "
            "basis. Persist at most 10 corrected records in the next record_state turn."
        )
    if error.startswith("contract_repair_without_tools_forbids_tool_actions"):
        return (
            "This is a tool-free contract repair turn. Do not return execute_tools or "
            "request_gate, even if you can describe a useful probe. Use submit_claims "
            "from already-read evidence, record_state for the exact coverage records "
            "already present in current_target_state, or finish when the ledgers are "
            "complete. A probe needs a later turn with provider tools, not a text-only "
            "tool request."
        )
    if error.startswith("record_state"):
        return (
            "record_state is a typed-state settlement action. Include a bounded batch of "
            "applicability_records, surface_review_records, input_unit_updates, or "
            "surface_endpoint_updates; for non-Web targets also use target_resource_updates, "
            "target_relation_updates, or target_flow_updates with resource-kind, locator, "
            "source and sink identities. Do not include tools, claims, hypotheses, or "
            "obligation updates in a pure record_state turn. Open obligations may remain open "
            "while these facts are recorded, but finish is still forbidden until every "
            "obligation has an independent Judge terminal verdict."
        )
    if error.startswith("execute_tools requires at least one tool call"):
        return (
            "An execute_tools decision must include at least one concrete provider-native "
            "tool call. If no target tool is needed, use submit_claims for ready evidence, "
            "use record_state to persist a bounded batch of applicability_records / "
            "surface_review_records, or use finish after those records are already in the "
            "ledger. Do not emit an empty tool batch."
        )
    if _is_missing_claim_contract_error(error):
        return (
            "submit_claims is only for one or more ready obligations. Include a "
            "claim_submissions list whose entries name a known obligation_id and "
            "carry the target-bound evidence they ask the Judge to verify. If no "
            "claim is ready yet, do not choose submit_claims: use record_state for "
            "coverage/applicability facts already observed, then continue probing "
            "on the next tool-enabled turn."
        )
    if error.startswith("claim_submission_cooldown_active"):
        return (
            "This exact terminal claim batch is in duplicate-submission cooldown. "
            "Do not submit it again without new typed evidence. Use target tools to "
            "advance a distinct observed surface or mechanism."
        )
    if error.startswith("settlement_proof_budget_exhausted"):
        return (
            "The proof-turn budget is exhausted. Stop opening new probes. Existing "
            "artifacts may still be read with resource_read when claim triage needs exact "
            "bytes. Submit claims "
            "from evidence already read. If coverage gaps remain, persist them in bounded "
            "batches with record_state, then finish on a later settlement turn. A Judge may "
            "still return needs_evidence and the bounded settlement turns will repair it."
        )
    if "artifact_not_read" in error:
        return (
            "Read every cited artifact with resource_read, then submit the "
            "claim again with its target-bound evidence references."
        )
    if "did not return a JSON decision" in error:
        return (
            "Return either provider-native tool calls or exactly one JSON "
            "decision object. Plain prose is not a valid Host target turn."
        )
    return (
        "Use only the documented decision names and typed state fields. "
        "Do not model a terminal obligation status."
    )


def _trim_evidence_index(state: HostTargetLoopState) -> None:
    """Bound transient evidence lookup while retaining cited evidence."""

    protected: set[str] = set()
    for row in (
        *state.obligations.values(),
        *state.hypotheses,
        *state.claim_submissions,
    ):
        protected.update(_string_values(row.get("evidence_refs")))
        protected.update(_string_values(row.get("evidence_ref")))
    protected_refs = [
        evidence_id
        for evidence_id in dict.fromkeys(state.evidence_refs)
        if evidence_id in protected
    ]
    protected_ref_set = set(protected_refs)
    for evidence_id in reversed(state.evidence_refs):
        if len(protected_refs) >= _MAX_EVIDENCE_INDEX:
            break
        if evidence_id not in protected_ref_set:
            protected_refs.append(evidence_id)
            protected_ref_set.add(evidence_id)
    if len(state.evidence_refs) > _MAX_EVIDENCE_INDEX or protected:
        state.evidence_refs = list(dict.fromkeys(protected_refs))
    if len(state.evidence_index) <= _MAX_EVIDENCE_INDEX:
        return
    kept_ids = [
        evidence_id
        for evidence_id, record in state.evidence_index.items()
        if evidence_id in protected or bool(record.get("agent_read"))
    ]
    kept_set = set(kept_ids)
    for evidence_id in reversed(state.evidence_index):
        if len(kept_ids) >= _MAX_EVIDENCE_INDEX:
            break
        if evidence_id not in kept_set:
            kept_ids.append(evidence_id)
            kept_set.add(evidence_id)
    kept_ids = list(dict.fromkeys(kept_ids))
    if len(kept_ids) > _MAX_EVIDENCE_INDEX:
        protected_existing = [
            evidence_id
            for evidence_id in kept_ids
            if evidence_id in protected
        ]
        remaining_ids = [
            evidence_id
            for evidence_id in kept_ids
            if evidence_id not in protected
        ]
        remaining_limit = max(0, _MAX_EVIDENCE_INDEX - len(protected_existing))
        kept_ids = [
            *protected_existing,
            *(remaining_ids[-remaining_limit:] if remaining_limit else []),
        ]
    state.evidence_index = {
        evidence_id: state.evidence_index[evidence_id]
        for evidence_id in kept_ids
    }


def compact_host_target_transcript(
    state: HostTargetLoopState,
    *,
    max_tokens: int | None = None,
    compact_to_ratio: float = 0.5,
) -> tuple[HostTargetLoopState, dict[str, Any]]:
    """Compact a long target transcript with LangChain's message trimmer.

    The durable workboard remains Journey-owned.  Only the generic provider
    history window is delegated to LangChain so token accounting and AI/tool
    message-pair preservation do not drift from the SDK used by the runtime.
    """

    configured = int(state.budget.get("transcript_max_tokens") or 0)
    ceiling = max(2_000, int(max_tokens or configured or 12_000))
    tokens_before = message_token_count(state.transcript)
    transcript_chars = _transcript_chars(state.transcript)
    if tokens_before <= ceiling:
        return state, {
            "compacted": False,
            "transcript_tokens": tokens_before,
            "ceiling_tokens": ceiling,
            "transcript_chars": transcript_chars,
        }
    target_tokens = max(
        500,
        int(ceiling * min(0.9, max(0.05, compact_to_ratio))),
    )
    compacted_messages = [
        message
        for message in state.transcript
        if _is_compacted_transcript_message(message)
    ]
    compactable = [
        message
        for message in state.transcript
        if not _is_compacted_transcript_message(message)
    ]
    # Keep the first compaction message byte-stable. Replacing it on every
    # compaction rewrote the first provider message after system/scope and
    # invalidated the cached suffix. Subsequent compactions keep that root and
    # only as many prior deltas as fit beside the fresh summary and recent tail.
    # The old implementation added the new summary after filling the entire
    # target budget, so every compaction exceeded its target and the next one
    # arrived sooner.
    keep_budget = max(500, target_tokens // 2)
    decision_trace_limit = max(2, min(12, target_tokens // 400))
    tool_trace_limit = max(2, min(20, target_tokens // 300))
    failure_trace_limit = max(1, min(10, target_tokens // 500))
    keep: list[dict[str, Any]] = []
    summary: dict[str, Any] = {}
    preserved: list[dict[str, Any]] = []
    omitted = 0
    for _attempt in range(2):
        keep = list(trim_message_window(compactable, max_tokens=keep_budget))
        omitted_source = compactable[:-len(keep)] if keep else compactable
        omitted = len(omitted_source)
        summary = {
            "role": "user",
            "content": json.dumps(
                redact_secrets({
                    "kind": (
                        "compacted_target_transcript_delta"
                        if compacted_messages
                        else "compacted_target_transcript"
                    ),
                    "notice": (
                        "Earlier target transcript was compacted. Continue from this "
                        "durable workboard; request artifacts again only when required."
                    ),
                    "durable_state_source": "current_target_state",
                    "decision_trace": _compacted_decision_trace(omitted_source)[
                        -decision_trace_limit:
                    ],
                    "tool_trace": _compacted_tool_trace(omitted_source)[
                        -tool_trace_limit:
                    ],
                    "failed_attempts": _compacted_failed_attempts(omitted_source)[
                        -failure_trace_limit:
                    ],
                    "omitted_transcript_messages": omitted,
                }),
                ensure_ascii=False,
                sort_keys=True,
            ),
        }
        preserved = []
        if compacted_messages:
            root = dict(compacted_messages[0])
            preserved = [root]
            reserve = max(
                0,
                target_tokens
                - message_token_count(keep)
                - message_token_count([summary]),
            )
            selected_deltas: list[dict[str, Any]] = []
            for message in reversed(compacted_messages[1:]):
                candidate = [root, dict(message), *selected_deltas]
                if message_token_count(candidate) > reserve:
                    break
                selected_deltas.insert(0, dict(message))
            preserved.extend(selected_deltas)
        total_tokens = message_token_count([*preserved, summary, *keep])
        if total_tokens <= target_tokens or keep_budget <= 500:
            break
        keep_budget = max(500, keep_budget - (total_tokens - target_tokens))
    update = state.model_copy(deep=True)
    update.transcript = [*preserved, summary, *keep]
    update.budget["transcript_compaction_epoch"] = (
        _non_negative_int(update.budget.get("transcript_compaction_epoch")) + 1
    )
    report = {
        "compacted": True,
        "transcript_tokens_before": tokens_before,
        "transcript_tokens_after": message_token_count(update.transcript),
        "transcript_chars_before": transcript_chars,
        "transcript_chars_after": _transcript_chars(update.transcript),
        "omitted_messages": omitted,
        "kept_messages": len(keep),
        "preserved_compaction_messages": len(preserved),
        "ceiling_tokens": ceiling,
        "target_tokens": target_tokens,
    }
    _record_context_metric(update, {"kind": "transcript_compaction", **report})
    return update, report


def _is_compacted_transcript_message(message: Any) -> bool:
    if not isinstance(message, Mapping) or str(message.get("role") or "") != "user":
        return False
    content = message.get("content")
    if not isinstance(content, str) or not content.lstrip().startswith("{"):
        return False
    try:
        value = json.loads(content)
    except (TypeError, ValueError):
        return False
    return isinstance(value, Mapping) and str(value.get("kind") or "") in {
        "compacted_target_transcript",
        "compacted_target_transcript_delta",
    }


def _compacted_decision_trace(
    messages: Iterable[Mapping[str, Any]],
) -> list[dict[str, str]]:
    '''Keep recent goals/reasons without copying durable target state.'''

    rows: list[dict[str, str]] = []
    for message in messages:
        if str(message.get("role") or "") != "assistant":
            continue
        value = _json_object(message.get("content"))
        if not value:
            continue
        decision = str(value.get("decision") or "").strip()
        reason = str(value.get("reason") or "").strip()
        if not decision and not reason:
            continue
        rows.append(
            {
                "decision": decision,
                "phase_label": str(value.get("phase_label") or ""),
                "reason": _bounded_text(reason, limit=240),
            }
        )
    return rows[-12:]


def _compacted_tool_trace(
    messages: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    '''Keep a replay index of prior actions; artifacts remain re-readable.'''

    rows: list[dict[str, Any]] = []
    for message in messages:
        if str(message.get("role") or "") != "tool":
            continue
        value = _json_object(message.get("content"))
        if not value or str(value.get("kind") or "") != "tool_result":
            continue
        rows.append(
            {
                "tool_id": str(value.get("tool_id") or ""),
                "status": str(value.get("status") or ""),
                "summary": _bounded_text(value.get("summary") or "", limit=280),
                "evidence_refs": _string_values(value.get("evidence_refs"))[:4],
            }
        )
    return rows[-20:]


def _compacted_failed_attempts(
    messages: Iterable[Mapping[str, Any]],
) -> list[dict[str, str]]:
    '''Retain non-success outcomes because they shape the next decision.'''

    successful = {"success", "completed", "ok", "reused_prior_result"}
    rows: list[dict[str, str]] = []
    for message in messages:
        if str(message.get("role") or "") != "tool":
            continue
        value = _json_object(message.get("content"))
        if not value or str(value.get("status") or "") in successful:
            continue
        rows.append(
            {
                "tool_id": str(value.get("tool_id") or ""),
                "status": str(value.get("status") or ""),
                "summary": _bounded_text(value.get("summary") or "", limit=260),
            }
        )
    return rows[-10:]


def _json_object(value: Any) -> dict[str, Any]:
    if not isinstance(value, str) or not value.lstrip().startswith("{"):
        return {}
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return dict(parsed) if isinstance(parsed, Mapping) else {}


def apply_host_subagent_message(
    state: HostTargetLoopState,
    message: Mapping[str, Any],
) -> HostTargetLoopState:
    """Deliver one child completion/message and wake the same parent loop."""

    update = state.model_copy(deep=True)
    row = dict(message)
    update.subagent_messages.append(row)
    agent_id = str(row.get("agent_id") or row.get("from_agent_id") or "").strip()
    child = update.subagents.get(agent_id)
    if child is not None:
        status = str(row.get("status") or row.get("agent_status") or "").strip()
        if status:
            child["status"] = status
        result = row.get("result")
        if isinstance(result, Mapping):
            child["result"] = dict(result)
        child["evidence_refs"] = _string_values(
            row.get("evidence_refs") or child.get("evidence_refs")
        )
    for record in row.get("evidence_records") or ():
        if not isinstance(record, Mapping):
            continue
        evidence_id = str(
            record.get("evidence_id") or record.get("id") or ""
        ).strip()
        if not evidence_id:
            continue
        update.evidence_index[evidence_id] = {
            **dict(record),
            "agent_read": True,
        }
        if evidence_id not in update.evidence_refs:
            update.evidence_refs.append(evidence_id)
    if update.loop_condition == "waiting_subagent":
        update.loop_condition = ""
    update.subagent_messages = update.subagent_messages[-_MAX_SUBAGENT_MESSAGES:]
    _trim_evidence_index(update)
    return update


def _typed_evidence_fact_preview(
    state: HostTargetLoopState,
    result: Mapping[str, Any],
    *,
    limit: int = 3,
) -> list[dict[str, Any]]:
    """Return the current result's durable typed facts in model-facing form."""

    refs = set(_string_values(result.get("evidence_refs") or result.get("evidence_ref")))
    if not refs:
        return []
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for fact in reversed(state.evidence_facts):
        if not isinstance(fact, Mapping) or not refs.intersection(
            _string_values(fact.get("evidence_refs"))
        ):
            continue
        kind = str(fact.get("kind") or "")
        target = str(fact.get("target") or "")
        summary = _bounded_text(
            redact_secrets(fact.get("summary") or ""),
            limit=180,
        )
        identity = (kind, target, summary)
        if identity in seen:
            continue
        seen.add(identity)
        rows.append(
            {
                "kind": kind,
                "target": target,
                "summary": summary,
                "evidence_refs": _string_values(fact.get("evidence_refs"))[:4],
                **{
                    key: str(fact.get(key) or "")
                    for key in ("resource_kind", "resource_id", "external_id", "label", "data_class")
                    if str(fact.get(key) or "").strip()
                },
            }
        )
        if len(rows) >= limit:
            break
    return rows


def _tool_transcript_message(
    result: Mapping[str, Any],
    *,
    output_limit: int | None = None,
    summary_limit_override: int | None = None,
) -> dict[str, Any]:
    tool_id = str(result.get("tool_id") or "")
    model_output = _content_tool_output(
        tool_id,
        result,
        limit_override=output_limit,
    )
    summary_limit = _MODEL_SUMMARY_TOOL_LIMITS.get(tool_id, 500)
    if summary_limit_override is not None:
        summary_limit = min(summary_limit, max(1, int(summary_limit_override)))
    if model_output:
        # HTTP summaries traditionally duplicated headers/body previews in
        # both ``summary`` and ``output``.  r61 grew to 539K transcript chars
        # and compacted at 180K.  Keep the status/header digest small once the
        # body-bearing output is present; full bytes remain artifact-addressable.
        summary_limit = min(summary_limit, 300)
    summary_source: Mapping[str, Any] = result
    if model_output:
        # Do not let the generic summary fall back to the same payload that is
        # already emitted as ``output``.  This was the second half of r61's
        # transcript growth: headers/body were stored once in summary and again
        # in the body-bearing preview.
        summary_source = {
            key: value
            for key, value in result.items()
            if key not in {"payload", "output", "stdout"}
        }
    summary = tool_result_summary(summary_source, limit=summary_limit)
    if (
        tool_id
        in {
            "curl_http_probe",
            "sqlmap_safe_probe",
            "browser_verify",
            "ffuf_content_discovery",
            "httpx_probe",
            "katana_crawl",
            "nuclei_safe_templates",
            "nmap_scan",
            "whatweb_fingerprint",
        }
        and len(str(result.get("summary") or "")) > summary_limit
    ):
        raw_summary = str(result.get("summary") or "")
        head_chars = max(24, summary_limit * 3 // 5)
        tail_chars = max(16, summary_limit - head_chars - 20)
        summary = (
            raw_summary[:head_chars].rstrip()
            + " ... [middle omitted] ... "
            + raw_summary[-tail_chars:].lstrip()
        )
    if model_output and summary and model_output in summary:
        summary = summary.split(model_output, 1)[0].rstrip()
    typed_fact_preview = bounded_typed_evidence_facts(
        result.get("typed_evidence_facts") or (),
        limit=3,
    )
    result_payload = _result_payload_mapping(result)
    repair_facts = result_payload.get("repair_facts")
    if not isinstance(repair_facts, Mapping):
        repair_facts = result.get("repair_facts")
    repair_facts = dict(repair_facts) if isinstance(repair_facts, Mapping) else {}
    if typed_fact_preview:
        summary_limit = min(summary_limit, 240)
    content = json.dumps(
        redact_secrets({
            "kind": "tool_result",
            "tool_id": tool_id,
            "status": str(result.get("status") or ""),
            # A 500-character network summary is usually consumed by response
            # headers.  The body then becomes invisible and the model pays an
            # extra resource_read turn for the same bytes.  Network tools get a
            # bounded body-bearing preview; non-network tools keep the compact
            # default.  Their full artifacts remain available for focused reads.
            "summary": summary,
            **({"output": model_output} if model_output else {}),
            **(
                {
                    "typed_evidence_facts": typed_fact_preview
                }
                if result.get("typed_evidence_facts")
                else {}
            ),
            **(
                {"output_truncated": True}
                if model_output.endswith(" ...[truncated]")
                else {}
            ),
            **({"repair_facts": repair_facts} if repair_facts else {}),
            "evidence_refs": _string_values(result.get("evidence_refs"))[:8],
            "artifact_refs": dict(
                list((result.get("artifact_refs") or {}).items())[:4]
            )
            if isinstance(result.get("artifact_refs"), Mapping)
            else {},
            "envelope_id": str(result.get("envelope_id") or ""),
        }),
        ensure_ascii=False,
        sort_keys=True,
    )
    message = {"role": "tool", "content": content}
    call_id = str(result.get("call_id") or "").strip()
    if call_id:
        message["tool_call_id"] = call_id
    return message


def _tool_transcript_messages(
    results: tuple[Mapping[str, Any], ...],
) -> tuple[dict[str, Any], ...]:
    """Bound the complete tool batch, not only each individual result.

    Eight concurrent content reads with independent four-kilobyte limits could
    add more than thirty thousand characters in one turn.  That forced repeated
    transcript compactions, reset the provider cache prefix, and made later
    turns more expensive than the work they performed.  Full outputs remain in
    their artifact/evidence handles; the transcript carries a fair per-call
    preview within one aggregate batch budget.
    """

    per_call = max(
        _MIN_TOOL_OUTPUT_CHARS,
        _TOOL_BATCH_OUTPUT_CHAR_BUDGET // max(1, len(results)),
    )
    per_call_summary = max(
        _MIN_TOOL_SUMMARY_CHARS,
        _TOOL_BATCH_SUMMARY_CHAR_BUDGET // max(1, len(results)),
    )
    return tuple(
        _tool_transcript_message(
            result,
            output_limit=per_call,
            summary_limit_override=per_call_summary,
        )
        for result in results
    )


def _content_tool_output(
    tool_id: str,
    result: Mapping[str, Any],
    *,
    limit_override: int | None = None,
) -> str:
    """Expose retrieved guidance/content instead of its one-line wrapper summary."""

    limit = _MODEL_OUTPUT_TOOL_LIMITS.get(tool_id)
    if not limit and tool_id.startswith("external_mcp:"):
        limit = 6_000
    if not limit:
        return ""
    if limit_override is not None:
        limit = min(limit, max(1, int(limit_override)))
    payload = result.get("payload")
    if payload in (None, "", {}, []):
        return ""
    rendered = json.dumps(
        redact_secrets(payload),
        ensure_ascii=False,
        sort_keys=True,
        default=str,
    )
    return _bounded_text(rendered, limit=limit)


def _remember_observed_skill_name(
    state: HostTargetLoopState,
    name: Any,
) -> None:
    normalized = str(name or "").strip()
    if not normalized:
        return
    existing = {
        str(value or "").strip().casefold(): str(value or "").strip()
        for value in state.observed_skill_names
        if str(value or "").strip()
    }
    existing.setdefault(normalized.casefold(), normalized)
    state.observed_skill_names = list(existing.values())[-64:]


def _merge_capability_result(
    state: HostTargetLoopState,
    result: Mapping[str, Any],
) -> None:
    """Retain model-selected guidance as durable working context.

    A skill load used to survive only in a compact tool-result row.  Once the
    transcript was compacted the selected procedure disappeared even though the
    Agent had explicitly loaded it.  Skills are therefore equipment state until
    the model unloads them, while knowledge/resource reads remain observations
    in the transcript and evidence ledger.
    """

    tool_id = str(result.get("tool_id") or "")
    arguments = result.get("request_arguments")
    arguments = arguments if isinstance(arguments, Mapping) else {}
    if tool_id == "skill_unload":
        name = str(arguments.get("name") or arguments.get("skill") or "").strip()
        if name:
            state.loaded_skills.pop(name, None)
        return
    if tool_id == "skill_load" and str(result.get("status") or "").lower() in _TOOL_READ_COMPLETED_STATUSES:
        name = str(
            arguments.get("name")
            or arguments.get("skill")
            or ""
        ).strip()
        _remember_observed_skill_name(state, name)
        for row in state.source_shortlist:
            if str(row.get("name") or "") == name:
                row["loaded"] = True
                row["selected_at_turn"] = state.turn_index
    if tool_id != "skill_load":
        return
    if str(result.get("status") or "").lower() not in _TOOL_READ_COMPLETED_STATUSES:
        return
    document = _tool_payload_document(result.get("payload"))
    skill = document.get("skill")
    skill = skill if isinstance(skill, Mapping) else {}
    name = str(
        skill.get("name")
        or arguments.get("name")
        or arguments.get("skill")
        or ""
    ).strip()
    if not name:
        return
    guidance = str(
        document.get("guidance")
        or skill.get("guidance")
        or skill.get("body")
        or skill.get("summary")
        or tool_result_summary(result)
    )
    state.loaded_skills[name] = {
        "name": name,
        "path": str(skill.get("path") or ""),
        "summary": _bounded_text(skill.get("summary") or "", limit=600),
        "guidance": _bounded_text(
            redact_secrets(guidance),
            limit=_MAX_LOADED_SKILL_GUIDANCE_CHARS,
        ),
        "loaded_at_turn": state.turn_index,
    }
    if len(state.loaded_skills) > _MAX_LOADED_SKILLS:
        state.loaded_skills = dict(
            list(state.loaded_skills.items())[-_MAX_LOADED_SKILLS:]
        )


def _merge_source_shortlist(
    state: HostTargetLoopState,
    result: Mapping[str, Any],
) -> None:
    """Persist methodology candidates independently from transient tool output."""

    if not tool_result_observed(result):
        return
    tool_id = str(result.get("tool_id") or "").strip()
    if tool_id not in {"skill_search", "skill_suggest", "skill_chain"}:
        return
    payload = _result_payload_mapping(result)
    rows = payload.get("results")
    if not isinstance(rows, list):
        rows = payload.get("skills")
    if not isinstance(rows, list):
        return
    existing = {
        str(row.get("name") or ""): dict(row)
        for row in state.source_shortlist
        if isinstance(row, Mapping) and str(row.get("name") or "")
    }
    for raw in rows[:16]:
        if not isinstance(raw, Mapping):
            continue
        name = str(raw.get("name") or raw.get("skill") or "").strip()
        if not name:
            continue
        _remember_observed_skill_name(state, name)
        prior = existing.get(name, {})
        existing[name] = {
            **prior,
            "name": name,
            "source": "skill",
            "kind": _bounded_text(raw.get("kind") or raw.get("category") or "", limit=80),
            "path": _bounded_text(raw.get("path") or "", limit=260),
            "summary": _bounded_text(
                raw.get("summary") or raw.get("description") or raw.get("purpose") or "",
                limit=360,
            ),
            "score": raw.get("score"),
            "tags": _string_values(raw.get("tags") or raw.get("capabilities"))[:12],
            "discovered_turn": int(prior.get("discovered_turn") or state.turn_index),
            "query": _bounded_text(payload.get("query") or "", limit=240),
            "loaded": bool(prior.get("loaded") or name in state.loaded_skills),
        }
    state.source_shortlist = sorted(
        existing.values(),
        key=lambda row: (
            not bool(row.get("loaded")),
            -int(row.get("discovered_turn") or 0),
            str(row.get("name") or ""),
        ),
    )[:32]


_MEMORY_KIND_ALIASES = {
    "instruction": "operator_instruction",
    "user_instruction": "operator_instruction",
    "fact": "durable_fact",
    "target_fact": "durable_fact",
    "failure": "failed_attempt",
}


def _memory_identity(row: Mapping[str, Any]) -> str:
    explicit = str(
        row.get("memory_id") or row.get("id") or row.get("key") or ""
    ).strip()
    if explicit:
        return explicit
    kind = str(row.get("kind") or "").strip().casefold()
    kind = _MEMORY_KIND_ALIASES.get(kind, kind)
    material = "\0".join(
        (
            kind,
            str(
                row.get("summary")
                or row.get("fact")
                or row.get("value")
                or row.get("text")
                or row.get("instruction")
                or ""
            ).strip().casefold(),
        )
    )
    return f"memory:{hashlib.sha256(material.encode('utf-8')).hexdigest()[:16]}"


def _normalize_memory_update(
    row: Mapping[str, Any],
    *,
    turn_index: int,
) -> dict[str, Any] | None:
    kind = str(row.get("kind") or row.get("memory_type") or "note").strip().lower()
    kind = _MEMORY_KIND_ALIASES.get(kind, kind or "note")
    summary = str(
        row.get("summary")
        or row.get("fact")
        or row.get("value")
        or row.get("text")
        or row.get("instruction")
        or ""
    ).strip()
    if not summary:
        return None
    normalized: dict[str, Any] = {
        "memory_id": _memory_identity({**dict(row), "kind": kind, "summary": summary}),
        "kind": kind[:80],
        "summary": _bounded_text(redact_secrets(summary), limit=1_200),
        "evidence_refs": _string_values(
            row.get("evidence_refs") or row.get("evidence_ref")
        )[:12],
        "obligation_id": _bounded_text(
            str(row.get("obligation_id") or row.get("claim_id") or ""),
            limit=240,
        ),
        "target": _bounded_text(str(row.get("target") or ""), limit=500),
        "class": _bounded_text(
            str(row.get("class") or row.get("claim_class") or ""), limit=100
        ),
        "reason": _bounded_text(str(row.get("reason") or ""), limit=600),
        "first_seen_turn": _non_negative_int(
            row.get("first_seen_turn") or turn_index
        ),
        "last_seen_turn": _non_negative_int(turn_index),
        "reinforcement_count": max(1, _non_negative_int(row.get("reinforcement_count") or 1)),
    }
    return normalized


def _merge_memory_update(
    state: HostTargetLoopState,
    row: Mapping[str, Any],
) -> None:
    kind = str(row.get("kind") or row.get("memory_type") or "").strip().lower()
    if kind in {"objective_contract", "goal_contract"}:
        raw_contract = row.get("contract") or row.get("objective_contract")
        if not isinstance(raw_contract, Mapping):
            raw_contract = {
                key: value
                for key, value in row.items()
                if key not in {"kind", "memory_type", "summary", "reason"}
            }
        contract = _normalize_objective_contract(state, raw_contract)
        if state.objective_contract:
            immutable_fields = (
                "effect_kind",
                "claim_classes",
                "target",
                "method",
                "required_evidence_kinds",
                "success_assertions",
                "proof_channel",
                "proof_payload_contract",
                "proof_payload_mode",
                "oracle_url",
                "oracle_method",
                "oracle_response_contract",
                "cleanup_requirements",
                "accepted_target_aliases",
                "accepted_evidence_refs",
                "accepted_claim_kinds",
            )
            changed = [
                field
                for field in immutable_fields
                if state.objective_contract.get(field) != contract.get(field)
            ]
            if changed:
                raise ValueError(
                    "objective_contract_already_established:"
                    + ",".join(changed)
                )
        state.objective_contract = {
            **(state.objective_contract or {}),
            **contract,
        }
        summary = str(row.get("summary") or "").strip() or (
            "Objective contract: effect="
            f"{contract['effect_kind']} target={contract['target']}"
        )
        normalized = _normalize_memory_update(
            {**dict(row), "kind": "objective_contract", "summary": summary},
            turn_index=state.turn_index,
        )
        if normalized is not None:
            state.memory.append(normalized)
        return
    if kind in {"proof_delivery_review", "proof_delivery_check"}:
        delivery_id = str(row.get("delivery_id") or "").strip()
        status = str(row.get("status") or "").strip().lower()
        reason = str(row.get("reason") or row.get("summary") or "").strip()
        if not delivery_id or not any(
            isinstance(item, Mapping)
            and str(item.get("delivery_id") or "") == delivery_id
            for item in state.proof_deliveries
        ):
            raise ValueError("proof_delivery_review_requires_known_delivery")
        if status not in {"match", "mismatch"}:
            raise ValueError("proof_delivery_review_requires_match_or_mismatch")
        if not reason:
            raise ValueError("proof_delivery_review_requires_reason")
        authoritative = next(
            (
                item
                for item in state.proof_reviews
                if isinstance(item, Mapping)
                and str(item.get("delivery_id") or "") == delivery_id
                and str(item.get("reviewed_by") or "") == "platform"
            ),
            None,
        )
        if authoritative is not None:
            state.proof_review_history = state.proof_review_history[-63:] + [
                {
                    "delivery_id": delivery_id,
                    "status": status,
                    "reason": _bounded_text(redact_secrets(reason), limit=600),
                    "reviewed_by": "model",
                    "accepted_as_authoritative": False,
                    "authoritative_status": str(
                        authoritative.get("status") or ""
                    ),
                    "turn_index": state.turn_index,
                }
            ]
            return
        state.proof_reviews = [
            item for item in state.proof_reviews
            if not (isinstance(item, Mapping) and item.get("delivery_id") == delivery_id)
        ][-63:] + [
            {
                "delivery_id": delivery_id,
                "status": status,
                "reason": reason,
                "reviewed_by": "model",
                "turn_index": state.turn_index,
            }
        ]
        row = {**dict(row), "kind": "proof_delivery_review", "summary": f"Proof delivery {delivery_id}: {status}. {reason}"}
    normalized = _normalize_memory_update(row, turn_index=state.turn_index)
    if normalized is None:
        return
    memory_id = str(normalized["memory_id"])
    for index, existing in enumerate(state.memory):
        if not isinstance(existing, Mapping) or _memory_identity(existing) != memory_id:
            continue
        prior = dict(existing)
        state.memory[index] = {
            **prior,
            **normalized,
            "first_seen_turn": _non_negative_int(
                prior.get("first_seen_turn") or normalized["first_seen_turn"]
            ),
            "reinforcement_count": _non_negative_int(
                prior.get("reinforcement_count")
            )
            + 1,
        }
        return
    state.memory.append(normalized)


def _normalize_oracle_response_contract(raw: Any) -> dict[str, Any]:
    """Validate declarative oracle-response interpretation without side effects."""

    if raw in (None, "", {}):
        return {}
    if not isinstance(raw, Mapping):
        raise ValueError("objective_contract_oracle_response_contract_invalid")
    source = str(raw.get("source") or "poll").strip().lower()
    response_kind = str(raw.get("response_kind") or "json").strip().lower()
    if source not in {"poll", "submit_response"}:
        raise ValueError("objective_contract_oracle_source_invalid")
    if response_kind not in {"json", "http_status", "text"}:
        raise ValueError("objective_contract_oracle_response_kind_invalid")

    def values(key: str) -> list[Any]:
        raw_values = raw.get(key) or ()
        if isinstance(raw_values, (str, int, float, bool)) or raw_values is None:
            raw_values = [raw_values]
        if not isinstance(raw_values, Sequence) or isinstance(
            raw_values, (str, bytes, bytearray)
        ):
            raise ValueError(f"objective_contract_{key}_invalid")
        normalized: list[Any] = []
        for item in list(raw_values)[:32]:
            if isinstance(item, bool) or isinstance(item, (int, float)):
                normalized.append(item)
            elif isinstance(item, str):
                normalized.append(
                    _bounded_text(redact_secrets(item), limit=200)
                )
            else:
                raise ValueError(f"objective_contract_{key}_invalid")
        return normalized

    def patterns(key: str) -> list[str]:
        raw_patterns = raw.get(key) or ()
        if isinstance(raw_patterns, str):
            raw_patterns = [raw_patterns]
        result = [
            _bounded_text(redact_secrets(str(item).strip()), limit=200)
            for item in raw_patterns
            if str(item).strip()
        ][:8]
        for pattern in result:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError("objective_contract_oracle_pattern_invalid") from exc
        return result

    normalized = {
        "source": source,
        "response_kind": response_kind,
        "verdict_path": _bounded_text(
            redact_secrets(str(raw.get("verdict_path") or "")),
            limit=300,
        ),
        "accepted_values": values("accepted_values"),
        "pending_values": values("pending_values"),
        "rejected_values": values("rejected_values"),
        "accepted_patterns": patterns("accepted_patterns"),
        "pending_patterns": patterns("pending_patterns"),
        "rejected_patterns": patterns("rejected_patterns"),
    }
    if response_kind == "json" and not normalized["verdict_path"]:
        raise ValueError("objective_contract_oracle_verdict_path_required")
    if not any(
        normalized[key]
        for key in (
            "accepted_values",
            "pending_values",
            "rejected_values",
            "accepted_patterns",
            "pending_patterns",
            "rejected_patterns",
        )
    ):
        raise ValueError("objective_contract_oracle_verdict_mapping_required")
    return normalized


def _normalize_objective_contract(
    state: HostTargetLoopState,
    raw: Mapping[str, Any],
) -> dict[str, Any]:
    """Validate the model-authored terminal objective without owning its choice."""

    target = _canonical_endpoint(
        raw.get("target")
        or raw.get("endpoint")
        or raw.get("asset")
        or state.target
    )
    claim_classes = list(
        dict.fromkeys(
            canonical_class_name(item)
            for item in (
                raw.get("claim_classes")
                or raw.get("required_categories")
                or raw.get("classes")
                or ()
            )
            if canonical_class_name(item)
        )
    )
    effect_kind = str(
        raw.get("effect_kind")
        or effect_kind_for_claim({"claim_class": claim_classes[0] if claim_classes else ""})
        or ""
    ).strip().lower()
    required_evidence = list(
        dict.fromkeys(
            str(item).strip()
            for item in raw.get("required_evidence_kinds") or ()
            if str(item).strip()
        )
    )
    success_assertions = list(
        dict.fromkeys(
            _bounded_text(redact_secrets(str(item).strip()), limit=500)
            for item in raw.get("success_assertions") or raw.get("assertions") or ()
            if str(item).strip()
        )
    )
    proof_channel = str(raw.get("proof_channel") or "").strip()
    proof_channel = _canonical_endpoint(proof_channel) if proof_channel else ""
    oracle_url = str(raw.get("oracle_url") or "").strip()
    oracle_url = _canonical_endpoint(oracle_url) if oracle_url else ""
    oracle_method = str(raw.get("oracle_method") or "GET").strip().upper()
    oracle_response_contract = _normalize_oracle_response_contract(
        raw.get("oracle_response_contract")
    )
    declared_channels = {
        endpoint
        for value in (state.objective_scope.get("proof_channels") or ())
        if (endpoint := _canonical_endpoint(value))
    }
    accepted_target_aliases = list(
        dict.fromkeys(
            endpoint
            for value in raw.get("accepted_target_aliases")
            or raw.get("target_aliases")
            or ()
            if (endpoint := _canonical_endpoint(value))
        )
    )
    accepted_evidence_refs = list(
        dict.fromkeys(
            str(value).strip()
            for value in raw.get("accepted_evidence_refs")
            or raw.get("evidence_refs")
            or ()
            if str(value).strip()
        )
    )[:32]
    accepted_claim_kinds = list(
        dict.fromkeys(
            kind
            for value in raw.get("accepted_claim_kinds")
            or raw.get("claim_kinds")
            or ()
            if (kind := _canonical_claim_kind(value, default=""))
            and kind != "coverage"
        )
    )
    raw_proof_payload_mode = str(
        raw.get("proof_payload_mode") or "required_keys"
    ).strip().lower()
    if raw_proof_payload_mode not in {"required_keys", "path_content_map"}:
        raise ValueError("objective_contract_proof_payload_mode_invalid")
    if not target:
        raise ValueError("objective_contract_requires_target")
    if not claim_classes and effect_kind in {"", "custom"}:
        raise ValueError("objective_contract_requires_effect_or_claim_class")
    if not success_assertions:
        raise ValueError("objective_contract_requires_success_assertions")
    if declared_channels and not proof_channel:
        raise ValueError("objective_contract_requires_declared_proof_channel")
    if proof_channel and proof_channel not in declared_channels:
        raise ValueError("objective_contract_proof_channel_not_declared")
    if oracle_url and not oracle_response_contract:
        raise ValueError("objective_contract_oracle_response_contract_required")
    if oracle_method not in {"GET", "HEAD", "POST"}:
        raise ValueError("objective_contract_oracle_method_invalid")
    proof_payload_contract = (
        raw.get("proof_payload_contract")
        or raw.get("proof_schema")
        or {}
    )
    if isinstance(proof_payload_contract, Mapping):
        proof_payload_contract = {
            str(key): _bounded_text(
                redact_secrets(value),
                limit=500,
            )
            for key, value in list(proof_payload_contract.items())[:32]
        }
    else:
        proof_payload_contract = _bounded_text(
            redact_secrets(proof_payload_contract),
            limit=2000,
        )
    return {
        "schema_version": "netsec.host_objective_contract/1",
        "effect_kind": effect_kind,
        "claim_classes": claim_classes,
        "target": target,
        "method": str(raw.get("method") or "GET").strip().upper(),
        "required_evidence_kinds": required_evidence,
        "success_assertions": success_assertions[:16],
        "proof_channel": proof_channel,
        "proof_payload_contract": proof_payload_contract,
        "proof_payload_mode": raw_proof_payload_mode,
        "oracle_url": oracle_url,
        "oracle_method": oracle_method,
        "oracle_response_contract": oracle_response_contract,
        "accepted_target_aliases": accepted_target_aliases[:32],
        "accepted_evidence_refs": accepted_evidence_refs,
        "accepted_claim_kinds": accepted_claim_kinds,
        "cleanup_requirements": list(
            dict.fromkeys(
                _bounded_text(redact_secrets(str(item).strip()), limit=500)
                for item in raw.get("cleanup_requirements") or ()
                if str(item).strip()
            )
        )[:16],
        "created_turn": _non_negative_int(
            (state.objective_contract or {}).get("created_turn")
            or state.turn_index
        ),
        "updated_turn": state.turn_index,
    }


def objective_contract_outcome(
    state: HostTargetLoopState,
    *,
    ledger: Any | None = None,
) -> dict[str, Any]:
    """Return objective progress while keeping finding/Judge authority separate."""

    contract = state.objective_contract if isinstance(state.objective_contract, Mapping) else {}
    if not contract:
        return {
            "schema_version": "netsec.host_objective_outcome/1",
            "status": "missing_contract",
            "satisfied": False,
            "accepted_evidence": False,
            "proof_delivered": False,
        }
    if ledger is None:
        from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger
        ledger = build_canonical_domain_ledger(state)
    targets = {
        endpoint
        for value in (
            contract.get("target"),
            *(contract.get("accepted_target_aliases") or ()),
        )
        if (endpoint := _canonical_endpoint(value))
    }
    target_prefixes = tuple(
        prefix
        for value in contract.get("accepted_target_prefixes") or ()
        if (prefix := str(value).strip().rstrip("/"))
    )
    contract_evidence_refs: set[str] = set()
    for reference in _string_values(contract.get("accepted_evidence_refs")):
        contract_evidence_refs.update(_evidence_reference_aliases(reference))
    accepted_claim_kinds = {
        _canonical_claim_kind(value, default="")
        for value in contract.get("accepted_claim_kinds") or ()
        if _canonical_claim_kind(value, default="")
    }
    classes = {
        canonical_class_name(item)
        for item in contract.get("claim_classes") or ()
        if canonical_class_name(item)
    }
    declared_effect = str(contract.get("effect_kind") or "").strip().lower()

    def evidence_matches(verdict: Any) -> bool:
        if not contract_evidence_refs:
            return False
        verdict_refs: set[str] = set()
        for reference in _string_values(getattr(verdict, "evidence_refs", ())):
            verdict_refs.update(_evidence_reference_aliases(reference))
        return bool(verdict_refs.intersection(contract_evidence_refs))

    accepted = [
        verdict
        for verdict in ledger.verdicts
        if verdict.status == "accepted"
        and bool(verdict.evidence_refs)
        and _canonical_claim_kind(verdict.claim_kind, default="observation")
        != "coverage"
        and (
            not accepted_claim_kinds
            or _canonical_claim_kind(verdict.claim_kind, default="observation")
            in accepted_claim_kinds
        )
        and (
            _canonical_endpoint(verdict.target) in targets
            or any(
                _canonical_endpoint(verdict.target).startswith(prefix + "/")
                or _canonical_endpoint(verdict.target) == prefix
                for prefix in target_prefixes
            )
            or evidence_matches(verdict)
        )
        and (
            (classes and canonical_class_name(verdict.claim_class) in classes)
            or (
                declared_effect not in {"", "custom"}
                and str(verdict.effect_kind or "").strip().lower()
                == declared_effect
            )
            or (
                bool(contract.get("adapter_id"))
                and not classes
                and not declared_effect
            )
        )
    ]
    proof_channel = _canonical_endpoint(contract.get("proof_channel"))
    delivered = [
        row
        for row in state.proof_deliveries
        if isinstance(row, Mapping)
        and str(row.get("status") or "") == "delivered"
        and (
            not proof_channel
            or _canonical_endpoint(row.get("proof_channel")) == proof_channel
        )
    ]
    delivered_ids = {
        str(row.get("delivery_id") or "")
        for row in delivered
        if str(row.get("delivery_id") or "")
    }
    reviewed = [
        row
        for row in state.proof_reviews
        if isinstance(row, Mapping)
        and str(row.get("status") or "") == "match"
        and str(row.get("delivery_id") or "") in delivered_ids
    ]
    oracle_contract = (
        contract.get("oracle_response_contract")
        if isinstance(contract.get("oracle_response_contract"), Mapping)
        else {}
    )
    oracle_url = _canonical_endpoint(contract.get("oracle_url"))
    oracle_required = bool(oracle_url and oracle_contract)
    decisive_checks = [
        row
        for row in state.oracle_checks
        if isinstance(row, Mapping)
        and str(row.get("verdict") or "") in {"accepted", "pending", "rejected"}
        and (
            not oracle_url
            or _canonical_endpoint(row.get("url")) == oracle_url
        )
    ]
    latest_oracle_check = decisive_checks[-1] if decisive_checks else {}
    oracle_verdict = str(latest_oracle_check.get("verdict") or "unknown")
    oracle_accepted = oracle_verdict == "accepted"
    required_delivery = bool(proof_channel)
    satisfied = bool(
        accepted
        and (
            not required_delivery
            or (delivered and reviewed)
        )
        and (not oracle_required or oracle_accepted)
    )
    return {
        "schema_version": "netsec.host_objective_outcome/1",
        "status": "achieved" if satisfied else "open",
        "satisfied": satisfied,
        "accepted_evidence": bool(accepted),
        "proof_delivered": bool(delivered),
        "proof_reviewed": bool(reviewed),
        "oracle_required": oracle_required,
        "oracle_verified": oracle_accepted,
        "oracle_verdict": oracle_verdict,
        "oracle_check_ids": [
            str(row.get("check_id") or "") for row in decisive_checks[-8:]
        ],
        "matching_targets": sorted(targets),
        "matching_target_prefixes": list(target_prefixes),
        "accepted_verdict_ids": [row.verdict_id for row in accepted[:16]],
        "proof_delivery_ids": [
            str(row.get("delivery_id") or "") for row in delivered[:16]
        ],
    }


def _trim_memory_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep durable instructions/facts before ephemeral bookkeeping."""

    if len(rows) <= _MAX_MEMORY_ITEMS:
        return rows
    priority = {
        "operator_instruction": 0,
        "durable_fact": 1,
        "failed_attempt": 2,
    }
    indexed = list(enumerate(rows))
    protected = [
        item
        for item in indexed
        if priority.get(str(item[1].get("kind") or "").strip().lower()) is not None
    ]
    # Instructions are smallest and most important; if the protected tier
    # itself exceeds the cap, retain the newest rows in each tier.
    protected.sort(
        key=lambda item: (
            priority[str(item[1].get("kind") or "").strip().lower()],
            -_non_negative_int(item[1].get("last_seen_turn")),
            -item[0],
        )
    )
    selected = protected[:_MAX_MEMORY_ITEMS]
    selected_ids = {item[0] for item in selected}
    remaining = _MAX_MEMORY_ITEMS - len(selected)
    if remaining:
        selected.extend(
            item
            for item in reversed(indexed)
            if item[0] not in selected_ids
        )
        selected = selected[:_MAX_MEMORY_ITEMS]
    selected.sort(key=lambda item: item[0])
    return [dict(row) for _index, row in selected]


def _result_payload_mapping(result: Mapping[str, Any]) -> dict[str, Any]:
    payload = result.get("payload")
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except (TypeError, ValueError):
            return {}
    if not isinstance(payload, Mapping):
        return {}
    for key in ("result", "json_value", "payload", "stdout"):
        nested = payload.get(key)
        if isinstance(nested, Mapping):
            return dict(nested)
        if isinstance(nested, str):
            try:
                decoded = json.loads(nested)
            except (TypeError, ValueError):
                continue
            if isinstance(decoded, Mapping):
                return dict(decoded)
    return dict(payload)


def _tool_request_arguments(
    result: Mapping[str, Any],
    payload: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Recover the request descriptor used to produce a tool result.

    The durable tool tail intentionally truncates very large argument JSON.
    Transaction workflows also embed the complete request descriptors in the
    result payload, so evidence extraction must merge those two views instead
    of treating a ``truncated_arguments_json`` envelope as the whole request.
    """

    raw = result.get("request_arguments")
    raw = dict(raw) if isinstance(raw, Mapping) else {}
    nested = raw.get("arguments")
    if isinstance(nested, Mapping):
        raw = {**raw, **dict(nested)}
    recovered: dict[str, Any] = {}
    if isinstance(payload, Mapping):
        for key in (
            "asset_id",
            "url",
            "target",
            "method",
            "headers",
            "cookie",
            "body",
            "body_type",
            "change",
            "rollback",
            "readback",
            "post_change_readback",
            "multipart_file",
            "multipart_fields",
        ):
            if key in payload:
                recovered[key] = payload[key]
    for key in ("truncated_arguments_json", "arguments_json"):
        value = raw.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        try:
            decoded = json.loads(value)
        except (TypeError, ValueError):
            continue
        if isinstance(decoded, Mapping):
            recovered.update(dict(decoded))
    recovered.update(raw)
    return recovered


def _request_auth_provenance(result: Mapping[str, Any]) -> dict[str, Any]:
    """Describe the request's authentication context without storing secrets."""

    arguments = _tool_request_arguments(result, _result_payload_mapping(result))
    headers = arguments.get("headers")
    headers = headers if isinstance(headers, Mapping) else {}
    header_names = {str(name or "").strip().lower() for name in headers}
    cookie_present = bool(
        any(name in {"cookie", "authorization"} for name in header_names)
        or str(arguments.get("cookie") or "").strip()
        or arguments.get("cookies")
        or str(arguments.get("cookie_jar") or "").strip()
        or str(arguments.get("load_cookie_jar_path") or "").strip()
        or str(arguments.get("cookie_jar_path") or "").strip()
    )
    session_id = str(
        result.get("attached_browser_session_id")
        or result.get("browser_session_id")
        or ""
    ).strip()
    explicit_auth_mode = str(arguments.get("auth_mode") or "").strip().lower()
    explicit_anonymous = (
        explicit_auth_mode in {"anonymous", "none"}
        and not cookie_present
        and not session_id
    )
    credential_ref = bool(
        str(arguments.get("credential_ref") or "").strip()
        or str(arguments.get("password_ref") or "").strip()
    )
    if session_id:
        auth_mode = "session_attached"
        basis = "agent_attached_browser_session"
    elif explicit_anonymous:
        auth_mode = "anonymous"
        basis = "explicit_anonymous_request"
    elif cookie_present or credential_ref:
        auth_mode = "credentialed_request"
        basis = "explicit_cookie_or_credential"
    else:
        auth_mode = "anonymous"
        basis = "no_cookie_authorization_or_session"
    return {
        "auth_mode": auth_mode,
        "cookie_present": cookie_present,
        "session_attached": bool(session_id),
        "auth_basis": basis,
        "request_header_names": sorted(header_names),
        "auth_provenance_source": "platform_request_arguments",
    }


def _merge_tool_shortlist(
    state: HostTargetLoopState,
    result: Mapping[str, Any],
) -> None:
    """Keep discovered capabilities durable after their result leaves context."""

    if not tool_result_observed(result):
        return
    tool_id = str(result.get("tool_id") or "").strip()
    source_kind = _SOURCE_TOOL_KINDS.get(tool_id) or (
        "external_mcp" if tool_id.startswith("external_mcp:") else ""
    )
    if source_kind and source_kind not in state.source_tools_used:
        state.source_tools_used = [*state.source_tools_used[-15:], source_kind]
    if tool_id == "tool_search":
        payload = _result_payload_mapping(result)
        rows = payload.get("results")
        if not isinstance(rows, list):
            return
        existing = {
            str(row.get("tool_id") or ""): dict(row)
            for row in state.tool_shortlist
            if isinstance(row, Mapping) and str(row.get("tool_id") or "")
        }
        for raw in rows[:24]:
            if not isinstance(raw, Mapping):
                continue
            discovered_id = str(raw.get("tool_id") or "").strip()
            if not discovered_id:
                continue
            prior = existing.get(discovered_id, {})
            existing[discovered_id] = {
                **prior,
                "tool_id": discovered_id,
                "purpose": _bounded_text(raw.get("purpose") or raw.get("title") or "", limit=240),
                "tool_group": _bounded_text(raw.get("tool_group") or "", limit=100),
                "source": _bounded_text(
                    raw.get("source")
                    or raw.get("tool_source")
                    or raw.get("tool_group")
                    or "",
                    limit=100,
                ),
                "risk_level": _bounded_text(raw.get("risk_level") or "", limit=60),
                "capabilities": _string_values(raw.get("capabilities"))[:12],
                "preconditions": _string_values(raw.get("preconditions"))[:8],
                "evidence_shapes": _string_values(raw.get("evidence_shapes"))[:8],
                "required_arguments": _string_values(
                    raw.get("required_arguments")
                )[:12],
                "schema_summary": _bounded_text(
                    raw.get("schema_summary") or "",
                    limit=500,
                ),
                "auth_requirement": _bounded_text(raw.get("auth_requirement") or "", limit=80),
                "callable": bool(raw.get("callable", True)),
                "query": _bounded_text(payload.get("query") or "", limit=240),
                "discovered_turn": int(state.turn_index),
                "used_count": int(prior.get("used_count") or 0),
                "last_used_turn": int(prior.get("last_used_turn") or 0),
            }
        state.tool_shortlist = sorted(
            existing.values(),
            key=lambda row: (int(row.get("discovered_turn") or 0), str(row.get("tool_id") or "")),
            reverse=True,
        )[:_MAX_TOOL_SHORTLIST]
        return
    if tool_id in {"tool_detail", "tool_call", ""}:
        return
    for row in state.tool_shortlist:
        if str(row.get("tool_id") or "") != tool_id:
            continue
        row["used_count"] = int(row.get("used_count") or 0) + 1
        row["last_used_turn"] = int(state.turn_index)


def _record_tool_usage(
    state: HostTargetLoopState,
    result: Mapping[str, Any],
) -> None:
    """Keep an exact per-tool execution ledger for cost and capability audits.

    ``source_tools_used`` records which *source kinds* (skill, knowledge, MCP)
    shaped the run. It is not a tool-call ledger: R84 called curl, browser and a
    state-change workflow while that list contained only skill/knowledge. Keep
    the two facts separate so tool efficiency and capability use are measurable.
    """

    tool_id = str(result.get("tool_id") or "").strip()
    if not tool_id:
        return
    status = str(result.get("status") or "unknown").strip().lower()
    successful = status in _TOOL_READ_COMPLETED_STATUSES or status in {
        "completed",
        "ok",
    }
    failed = status in {
        "blocked",
        "cancelled",
        "canceled",
        "error",
        "failed",
        "timeout",
    }
    row = dict(state.tool_usage.get(tool_id) or {})
    row.update(
        {
            "tool_id": tool_id,
            "calls": int(row.get("calls") or 0) + 1,
            "successful_calls": int(row.get("successful_calls") or 0)
            + (1 if successful else 0),
            "failed_calls": int(row.get("failed_calls") or 0)
            + (1 if failed else 0),
            "last_status": status,
            "last_turn": int(state.turn_index),
            "source": (
                "external_mcp"
                if tool_id.startswith("external_mcp:")
                else str(row.get("source") or "native")
            ),
        }
    )
    evidence_refs = _string_values(
        result.get("evidence_refs") or result.get("evidence_ref")
    )
    row["evidence_ref_count"] = len(
        set(
            (
                *[str(item) for item in row.get("evidence_refs_sample") or ()],
                *evidence_refs,
            )
        )
    )
    row["evidence_refs_sample"] = list(
        dict.fromkeys(
            (
                *[str(item) for item in row.get("evidence_refs_sample") or ()],
                *evidence_refs,
            )
        )
    )[-8:]
    state.tool_usage[tool_id] = row
    if len(state.tool_usage) > 64:
        ordered = sorted(
            state.tool_usage.items(),
            key=lambda item: int(item[1].get("last_turn") or 0),
        )[-64:]
        state.tool_usage = dict(ordered)


def _tool_payload_document(payload: Any) -> dict[str, Any]:
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except (TypeError, ValueError):
            return {}
    if not isinstance(payload, Mapping):
        return {}
    if str(payload.get("type") or "") == "skill_load_result" or isinstance(
        payload.get("skill"), Mapping
    ):
        return dict(payload)
    for key in ("result", "stdout", "output", "payload", "json_value"):
        nested = _tool_payload_document(payload.get(key))
        if nested:
            return nested
    return {}


def _merge_subagent_result(
    state: HostTargetLoopState,
    result: Mapping[str, Any],
) -> None:
    tool_id = str(result.get("tool_id") or "")
    arguments = (
        result.get("request_arguments")
        if isinstance(result.get("request_arguments"), Mapping)
        else {}
    )
    payload = result.get("payload") if isinstance(result.get("payload"), Mapping) else {}
    if tool_id == "agent_spawn":
        agent_id = str(payload.get("agent_id") or "").strip()
        obligation_id = str(arguments.get("obligation_id") or "").strip()
        if not agent_id:
            raise ValueError("agent_spawn_result_missing_agent_id")
        if not obligation_id:
            raise ValueError("agent_spawn_requires_obligation_id")
        if obligation_id not in state.obligations:
            raise ValueError(f"agent_spawn_unknown_obligation:{obligation_id}")
        state.subagents[agent_id] = {
            "agent_id": agent_id,
            "task_id": str(payload.get("task_id") or ""),
            "name": str(payload.get("name") or arguments.get("name") or ""),
            "profile": str(arguments.get("profile") or ""),
            "obligation_id": obligation_id,
            "evidence_contract": _string_values(arguments.get("evidence_contract")),
            "status": str(payload.get("status") or "running"),
            "result": {},
            "evidence_refs": [],
            "result_consumed": False,
        }
        return
    if tool_id == "agent_send_message":
        target = str(
            payload.get("target_agent_id")
            or arguments.get("target_agent_id")
            or ""
        ).strip()
        if target:
            state.subagent_messages.append(
                {
                    "direction": "outbound",
                    "agent_id": target,
                    "message": str(arguments.get("message") or ""),
                    "message_type": str(arguments.get("message_type") or "information"),
                }
            )
        return
    if tool_id == "agent_wait":
        for message in payload.get("messages") or ():
            if isinstance(message, Mapping):
                row = dict(message)
                state.subagent_messages.append(row)
                agent_id = str(
                    row.get("agent_id") or row.get("from_agent_id") or ""
                ).strip()
                child = state.subagents.get(agent_id)
                if child is not None:
                    child["result_consumed"] = True
                    child["result_consumed_turn"] = state.turn_index
        return
    if tool_id in {"agent_finish", "agent_stop"}:
        target = str(
            payload.get("agent_id")
            or arguments.get("target_agent_id")
            or ""
        ).strip()
        child = state.subagents.get(target)
        if child is None:
            return
        child["status"] = "completed" if tool_id == "agent_finish" else "stopped"
        child["result"] = dict(payload)
        child["evidence_refs"] = _string_values(
            arguments.get("evidence_refs")
            or result.get("evidence_refs")
        )


def _compact_verdicts(
    verdicts: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for verdict in verdicts:
        rows.append(
            {
                "obligation_id": str(
                    verdict.get("obligation_id")
                    or verdict.get("obligation_ref")
                    or ""
                ),
                "status": str(
                    verdict.get("status") or verdict.get("verdict") or ""
                ),
                "missing": _string_values(verdict.get("missing"))[:8],
                "reason": _bounded_text(verdict.get("reason") or "", limit=360),
                "evidence_refs": _string_values(
                    verdict.get("evidence_refs")
                    or verdict.get("evidence_ref")
                )[:12],
            }
        )
    return rows[:48]


def _transcript_chars(messages: Iterable[Mapping[str, Any]]) -> int:
    return sum(_message_chars(message) for message in messages)


def _message_chars(message: Mapping[str, Any]) -> int:
    return len(json.dumps(dict(message), ensure_ascii=False, default=str))


def _bounded_text(value: Any, *, limit: int) -> str:
    if isinstance(value, str):
        text = value
    else:
        text = json.dumps(value, ensure_ascii=False, default=str)
    if len(text) <= limit:
        return text
    return text[: limit - 15].rstrip() + " ...[truncated]"


def _guidance_transcript_message(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Append bounded dynamic guidance without duplicating the typed workboard.

    Checkpoints and coverage-gap instructions are useful on the turn that emits
    them, but later prompts already receive the canonical frontier in the typed
    state tail. A large list embedded in append-only history therefore costs
    every remaining model call while adding no durable fact. Keep ordinary
    guidance byte-stable; only an oversized message is reduced to its kind,
    instruction and list counts.
    """

    rendered = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
    if len(rendered) <= _TRANSCRIPT_GUIDANCE_MAX_CHARS:
        return {"role": "user", "content": rendered}
    compact: dict[str, Any] = {
        "kind": _bounded_text(payload.get("kind") or "guidance", limit=80),
        "instruction": _bounded_text(payload.get("instruction") or "", limit=1_800),
        "_history_compacted": True,
        "_original_chars": len(rendered),
    }
    for key in ("reason", "attempt", "cooldown_until_turn"):
        value = payload.get(key)
        if isinstance(value, str):
            compact[key] = _bounded_text(value, limit=600)
        elif value is not None:
            compact[key] = value
    for key, value in payload.items():
        if key in compact or key == "instruction":
            continue
        if isinstance(value, (list, tuple)):
            compact[f"{key}_count"] = len(value)
        elif isinstance(value, Mapping):
            compact[f"{key}_keys"] = [
                _bounded_text(item, limit=80) for item in list(value)[:12]
            ]
    compact["_history_policy"] = (
        "The canonical typed workboard retains the complete current rows; this "
        "append-only copy keeps only stable guidance and collection counts."
    )
    return {
        "role": "user",
        "content": json.dumps(compact, ensure_ascii=False, sort_keys=True),
    }


def tool_result_summary(
    result: Mapping[str, Any],
    *,
    limit: int = 500,
) -> str:
    """Return the smallest useful observation without injecting a raw log."""

    payload = result.get("payload")
    candidates: list[Any] = [result.get("summary")]
    if isinstance(payload, Mapping):
        candidates.extend(
            payload.get(key)
            for key in (
                "summary",
                "output_summary",
                "message",
                "error",
                "result_preview",
                "response_preview",
                "content_preview",
                "content",
                "text",
                "detail",
                "outcome",
                "observations",
                "json_value",
                "matches",
                "output",
                "stdout",
                "stderr",
                "status",
                "status_code",
                "returncode",
            )
        )
    envelope = result.get("envelope")
    if isinstance(envelope, Mapping):
        candidates.extend(
            (
                envelope.get("summary"),
                envelope.get("key_facts"),
            )
        )
    candidates.extend(
        (
            result.get("error"),
            result.get("status"),
            payload,
        )
    )
    for value in candidates:
        if value is None or value == "" or value == {} or value == []:
            continue
        text = _bounded_text(
            redact_secrets(value),
            limit=limit,
        ).strip()
        if text:
            return text
    return ""


def _compact_durable_tool_result(result: Mapping[str, Any]) -> dict[str, Any]:
    """Keep replay handles and readings, not a second copy of every artifact."""

    arguments = (
        dict(result.get("request_arguments") or {})
        if isinstance(result.get("request_arguments"), Mapping)
        else {}
    )
    rendered_arguments = json.dumps(
        arguments,
        ensure_ascii=False,
        sort_keys=True,
        default=str,
    )
    if len(rendered_arguments) > _MAX_TRANSCRIPT_TOOL_ARGUMENT_CHARS:
        arguments = {
            "truncated_arguments_json": rendered_arguments[
                : max(40, _MAX_TRANSCRIPT_TOOL_ARGUMENT_CHARS - 120)
            ],
            "original_chars": len(rendered_arguments),
        }
    artifact_refs = (
        {
            str(key): str(value)
            for key, value in list(result.get("artifact_refs").items())[:4]
        }
        if isinstance(result.get("artifact_refs"), Mapping)
        else {}
    )
    loaded_skill = (
        _skill_load_audit(result)
        if str(result.get("tool_id") or "") == "skill_load"
        else {}
    )
    return {
        "call_id": str(result.get("call_id") or ""),
        "tool_id": str(result.get("tool_id") or ""),
        "argument_fingerprint": str(result.get("argument_fingerprint") or ""),
        "status": str(result.get("status") or ""),
        "summary": tool_result_summary(result, limit=450),
        "request_arguments": arguments,
        "artifact_refs": artifact_refs,
        "evidence_refs": _string_values(result.get("evidence_refs"))[:24],
        "envelope_id": str(result.get("envelope_id") or ""),
        "turn_index": _non_negative_int(result.get("turn_index")),
        "duration_ms": _non_negative_int(result.get("duration_ms")),
        "error": str(result.get("error") or "")[:600],
        "observation_control": (
            dict(result.get("observation_control") or {})
            if isinstance(result.get("observation_control"), Mapping)
            else {}
        ),
        **(
            {"intentional_refresh": True}
            if bool(result.get("intentional_refresh"))
            else {}
        ),
        **({"loaded_skill": loaded_skill} if loaded_skill else {}),
        **(
            {
                "reused_from_call_id": str(
                    result.get("reused_from_call_id") or ""
                )
            }
            if result.get("reused_from_call_id")
            else {}
        ),
    }


def _skill_load_audit(result: Mapping[str, Any]) -> dict[str, Any]:
    if str(result.get("status") or "").lower() not in _TOOL_READ_COMPLETED_STATUSES:
        return {}
    document = _tool_payload_document(result.get("payload"))
    skill = document.get("skill")
    skill = skill if isinstance(skill, Mapping) else {}
    body = str(
        document.get("guidance")
        or skill.get("guidance")
        or skill.get("body")
        or ""
    )
    if not body:
        return {}
    return {
        "name": str(skill.get("name") or ""),
        "path": str(skill.get("path") or ""),
        "body_chars": len(body),
        "body_tokens_estimate": max(1, (len(body) + 3) // 4),
        "body_sha": hashlib.sha256(body.encode("utf-8")).hexdigest()[:16],
    }


def _merge_model_usage(
    current: Mapping[str, Any],
    usage: Mapping[str, Any],
) -> dict[str, Any]:
    def number(*keys: str) -> int:
        for key in keys:
            value = usage.get(key)
            if isinstance(value, (int, float)):
                return int(value)
        return 0

    prompt = number("prompt_tokens", "input_tokens")
    cached = number(
        "cached_prompt_tokens",
        "cached_tokens",
        "cached_input_tokens",
        "prompt_cache_hit_tokens",
    )
    uncached = number(
        "uncached_prompt_tokens",
        "uncached_tokens",
        "uncached_input_tokens",
        "prompt_cache_miss_tokens",
    )
    if not uncached and prompt:
        uncached = max(0, prompt - cached)
    completion = number("completion_tokens", "output_tokens")
    cost = usage.get("cost_usd")
    merged = {
        "calls": int(current.get("calls") or 0) + 1,
        "prompt_tokens": int(current.get("prompt_tokens") or 0) + prompt,
        "cached_prompt_tokens": int(current.get("cached_prompt_tokens") or 0) + cached,
        "uncached_prompt_tokens": int(current.get("uncached_prompt_tokens") or 0) + uncached,
        "completion_tokens": int(current.get("completion_tokens") or 0) + completion,
        "cost_usd": round(float(current.get("cost_usd") or 0.0) + float(cost or 0.0), 6),
    }
    total_prompt = merged["prompt_tokens"]
    merged["cache_hit_rate"] = (
        round(merged["cached_prompt_tokens"] / total_prompt, 4)
        if total_prompt
        else 0.0
    )
    return merged


def build_host_target_agent_loop_graph_spec() -> AgentGraphSpec:
    """Build the five-role lifecycle plus control-plane interrupts."""

    return ensure_graph_spec_valid(
        AgentGraphSpec(
            graph_id="netsec-v2-host-target-agent-loop",
            title="Host Target Session: persistent Agent loop + independent verification",
            entrypoint=INITIALIZE,
            terminal_nodes=(FINISH,),
            state_contract={
                "target": "The single approved Host target owned by this session.",
                "scope_snapshot_id": "Immutable authorization boundary.",
                "target_state": "Typed observed services, inputs, auth and technology state.",
                "hypotheses": "Model-authored falsifiable hypotheses.",
                "obligations": "Workboard keyed by obligation identity.",
                "evidence_refs": "Target-bound evidence index.",
                "evidence_index": "Canonical evidence records keyed by evidence id.",
                "recent_results": "Compact tool results with artifact readback handles.",
                "memory": "Durable facts and prior attempts for this target.",
                "project_memory": "Reviewable cross-mission project memory.",
                "transcript": "Append-only model conversation for this target session.",
                "context_metrics": "Prompt segment, compaction and cache/cost readings.",
                "model_usage": "Cumulative provider usage for this target session.",
                "subagents": "Model-delegated child Agents bound to target obligations.",
                "subagent_messages": "Structured child results and coordination messages.",
                "budget": "Turn, token, time, cost and tool-call budgets.",
                "pending_gate": "One unresolved human decision, if any.",
                "claim_submissions": "Claims awaiting independent judge verification.",
            },
            nodes=(
                AgentGraphNode(
                    node_id=INITIALIZE,
                    title="Initialize persistent target state",
                    kind="supervisor",
                    agent_role="host_pentest",
                    netsec_service="netsec_control_plane.host_session",
                    state_reads=("target", "scope_snapshot_id"),
                    state_writes=(
                        "target_state",
                        "target_graph",
                        "obligations",
                        "evidence_refs",
                        "memory",
                    ),
                ),
                AgentGraphNode(
                    node_id=AGENT_TURN,
                    title="Agent plans, observes, hypothesizes and chooses capabilities",
                    kind="host_pentest_worker",
                    agent_role="host_pentest",
                    netsec_service="netsec_legacy_v2_runtime.host_target_worker",
                    owns_tools=True,
                    owns_attack_tools=True,
                    state_reads=(
                        "target_state",
                        "hypotheses",
                        "obligations",
                        "evidence_refs",
                        "recent_results",
                        "memory",
                        "budget",
                    ),
                    state_writes=(
                        "hypotheses",
                        "obligations",
                        "memory",
                        "phase_label",
                        "pending_tool_calls",
                        "pending_gate",
                        "claim_submissions",
                        "target_graph",
                    ),
                ),
                AgentGraphNode(
                    node_id=TOOL_ACTIONS,
                    title="Execute capability-directed tool batch",
                    kind="host_pentest_worker",
                    agent_role="host_pentest",
                    netsec_service="netsec_control_plane.tool_gateway",
                    owns_tools=True,
                    owns_attack_tools=True,
                    state_reads=("pending_tool_calls", "target_state", "target_graph"),
                    state_writes=(
                        "recent_results",
                        "evidence_refs",
                        "evidence_index",
                        "evidence_facts",
                        "target_graph",
                    ),
                ),
                AgentGraphNode(
                    node_id=HUMAN_GATE,
                    title="Resolve boundedly one high-risk or scope decision",
                    kind="human_gate",
                    agent_role="host_pentest",
                    netsec_service="netsec_control_plane.action_requests",
                    state_reads=("pending_gate",),
                    state_writes=("pending_gate", "memory"),
                ),
                AgentGraphNode(
                    node_id=VERIFY_CLAIMS,
                    title="Independently verify submitted claims",
                    kind="evidence_worker",
                    agent_role="evidence_judge",
                    netsec_service="netsec_control_plane.host_evidence",
                    state_reads=(
                        "claim_submissions",
                        "obligations",
                        "evidence_refs",
                    ),
                    state_writes=("obligations", "judge_feedback"),
                ),
                AgentGraphNode(
                    node_id=FINISH,
                    title="Finish only when the target workboard is terminal",
                    kind="report_worker",
                    agent_role="report_writer",
                    netsec_service="netsec_control_plane.reporting",
                    state_reads=("obligations", "budget", "terminal_status"),
                    state_writes=("terminal_status",),
                ),
            ),
            edges=(
                AgentGraphEdge(
                    source=INITIALIZE,
                    target=AGENT_TURN,
                    framework_target="langgraph_edge",
                ),
                AgentGraphEdge(
                    source=AGENT_TURN,
                    target=TOOL_ACTIONS,
                    condition="execute_tools",
                    framework_target="langgraph_conditional_edge",
                ),
                AgentGraphEdge(
                    source=AGENT_TURN,
                    target=AGENT_TURN,
                    condition="contract_repair",
                    framework_target="langgraph_conditional_edge",
                ),
                AgentGraphEdge(
                    source=AGENT_TURN,
                    target=HUMAN_GATE,
                    condition="request_gate",
                    framework_target="langgraph_conditional_edge",
                    gate="human_in_the_loop",
                ),
                AgentGraphEdge(
                    source=AGENT_TURN,
                    target=VERIFY_CLAIMS,
                    condition="submit_claims",
                    framework_target="langgraph_conditional_edge",
                ),
                AgentGraphEdge(
                    source=AGENT_TURN,
                    target=FINISH,
                    condition="finish",
                    framework_target="langgraph_conditional_edge",
                ),
                AgentGraphEdge(
                    source=TOOL_ACTIONS,
                    target=AGENT_TURN,
                    framework_target="langgraph_edge",
                ),
                AgentGraphEdge(
                    source=HUMAN_GATE,
                    target=AGENT_TURN,
                    condition="gate_resolved",
                    framework_target="langgraph_conditional_edge",
                ),
                AgentGraphEdge(
                    source=HUMAN_GATE,
                    target=FINISH,
                    condition="operator_stopped",
                    framework_target="langgraph_conditional_edge",
                ),
                AgentGraphEdge(
                    source=VERIFY_CLAIMS,
                    target=AGENT_TURN,
                    condition="evidence_needs_work",
                    framework_target="langgraph_conditional_edge",
                ),
                AgentGraphEdge(
                    source=VERIFY_CLAIMS,
                    target=FINISH,
                    condition="claims_terminal",
                    framework_target="langgraph_conditional_edge",
                ),
            ),
            invariants=(
                "One Host run owns one target and one active Agent session.",
                "The Agent owns sequence, hypotheses, capability choice and claims.",
                "The platform owns scope, policy, evidence identity, budgets and persistence.",
                "Stage labels are projections; they never create new cognitive tasks.",
                "A claim is terminal only after independent verification.",
                "Finish is forbidden while required obligations remain open.",
            ),
            long_task_capabilities=(
                "global_state",
                "iterative_repair_loop",
                "checkpoint_resume",
                "fork_from_checkpoint",
                "human_in_the_loop_interrupts",
                "multi_agent_subgraphs",
                "context_compression",
                "knowledge_retrieval",
                "skill_loading_and_distillation",
                "native_tool_runtime_wrapped_as_langchain_tools",
                "external_mcp_connector_after_review",
            ),
            state_lanes=tuple(
                item.model_dump(mode="json") for item in default_state_lanes()
            ),
            human_interrupts=tuple(
                item.model_dump(mode="json") for item in default_human_interrupts()
            ),
            checkpoint_policy=default_checkpoint_policy().model_dump(mode="json"),
            metadata={
                "orchestration_framework": "LangGraph",
                "stage_boundary": "target_session_agent_loop",
                "external_state_inputs": {
                    "target": "handoff",
                    "scope_snapshot_id": "handoff",
                    "budget": "runtime",
                },
                "loop_roles": [
                    INITIALIZE,
                    AGENT_TURN,
                    TOOL_ACTIONS,
                    HUMAN_GATE,
                    VERIFY_CLAIMS,
                    FINISH,
                ],
                "lifecycle_roles": [
                    "enumerate",
                    "decide",
                    "prove",
                    "verify",
                    "close",
                ],
                "node_role_map": {
                    INITIALIZE: "enumerate",
                    AGENT_TURN: "decide",
                    TOOL_ACTIONS: "prove",
                    VERIFY_CLAIMS: "verify",
                    FINISH: "close",
                    HUMAN_GATE: "control_plane_interrupt",
                },
                "terminal_roles": {
                    "budget_exhausted": "truthful_partial",
                    "cancelled": "cancelled",
                },
            },
        )
    )


def open_obligation_ids(state: HostTargetLoopState) -> tuple[str, ...]:
    return tuple(
        obligation_id
        for obligation_id, row in state.obligations.items()
        if str(row.get("status") or "pending") not in {
            "accepted",
            "refuted",
            "inconclusive",
            "not_attempted",
        }
        or bool(row.get("retry_open"))
    )


def _terminalize_unresolved_obligations(
    state: HostTargetLoopState,
    *,
    reason: str,
    obligation_ids: Iterable[str] | None = None,
) -> tuple[str, ...]:
    """Close residual work truthfully when the bounded session cannot continue.

    This is a session disposition, not a vulnerability verdict.  Accepted and
    otherwise Judge-decided obligations are never modified; only still-open work
    becomes ``not_attempted`` so an infrastructure outage or exhausted repair
    contract cannot turn already-proven findings into a failed mission.
    """

    if obligation_ids is None:
        targets = open_obligation_ids(state)
    else:
        targets = tuple(
            dict.fromkeys(
                str(obligation_id)
                for obligation_id in obligation_ids
                if str(obligation_id) in state.obligations
            )
        )
    terminal = {"accepted", "refuted", "inconclusive", "not_attempted"}
    targets = tuple(
        obligation_id
        for obligation_id in targets
        if str(state.obligations[obligation_id].get("status") or "pending")
        not in terminal
    )
    known_refs = set(_string_values(getattr(state, "evidence_refs", ())))
    known_refs.update(str(key) for key in getattr(state, "evidence_index", {}))
    known_aliases = {
        alias
        for reference in known_refs
        for alias in _evidence_reference_aliases(reference)
    }
    for obligation_id in targets:
        row = state.obligations[obligation_id]
        prior_status = str(row.get("status") or "pending")
        row["status"] = "not_attempted"
        row["retry_open"] = False
        row["missing"] = list(
            dict.fromkeys(
                [
                    *_string_values(row.get("missing")),
                    reason,
                ]
            )
        )
        prior_reason = str(row.get("reason") or "").strip()
        row["reason"] = (
            f"Session ended before this obligation became terminal "
            f"(prior_status={prior_status}; reason={reason})."
            + (f" Previous detail: {prior_reason}" if prior_reason else "")
        )
        row["terminalized_by"] = "host_settlement"
        valid_refs: list[str] = []
        dropped_refs: list[str] = []
        for reference in _string_values(row.get("evidence_refs")):
            aliases = _evidence_reference_aliases(reference)
            if aliases.intersection(known_aliases):
                valid_refs.append(reference)
            else:
                dropped_refs.append(reference)
        row["evidence_refs"] = list(dict.fromkeys(valid_refs))
        if dropped_refs:
            row["dropped_unknown_evidence_refs"] = list(dict.fromkeys(dropped_refs))
        _reconcile_terminal_hypothesis_status(
            state,
            row,
            status="not_attempted",
        )
    return targets


def _surface_key(target: Any, method: Any, parameter: Any) -> tuple[str, str, str]:
    target_text = _canonical_endpoint(target) or str(target or "").strip()
    if target_text:
        parsed = urlparse(target_text)
        if parsed.scheme and parsed.netloc:
            target_text = (
                f"{parsed.scheme}://{parsed.netloc}"
                f"{parsed.path.rstrip('/') or '/'}"
            )
    return (
        target_text.rstrip("/").casefold(),
        str(method or "GET").strip().upper(),
        str(parameter or "").strip().casefold(),
    )


def _surface_parameter_tokens(parameter: Any) -> frozenset[str]:
    return frozenset(subject_tokens(parameter))


def _surface_is_covered(
    key: tuple[str, str, str],
    tested: set[tuple[str, str, str]],
) -> bool:
    if key in tested:
        return True
    wanted_tokens = _surface_parameter_tokens(key[2])
    if not wanted_tokens:
        return False
    for target, method, parameter in tested:
        if target != key[0] or method != key[1]:
            continue
        if wanted_tokens.issubset(_surface_parameter_tokens(parameter)):
            return True
    return False


def _resolve_obligation_reference(
    state: HostTargetLoopState,
    reference: str,
    claim: Mapping[str, Any] | None = None,
) -> str:
    """Resolve a stale hypothesis id to one already-created typed obligation."""

    ref = str(reference or "").strip()
    if not ref:
        return ""
    if ref in state.obligations:
        # An exact obligation id is the single authoritative reference. A stale
        # display label or semantic alias must never replace it. Compatibility
        # is validated by the caller before the claim reaches the Judge.
        return ref
    aliases = {ref}
    for prefix in ("obligation:hypothesis:", "hypothesis:"):
        if ref.startswith(prefix):
            aliases.add(ref[len(prefix) :])
    if isinstance(claim, Mapping):
        for key in ("source_hypothesis_id", "hypothesis_id"):
            value = str(claim.get(key) or "").strip()
            if value:
                aliases.add(value)
    matches = [
        obligation_id
        for obligation_id, row in state.obligations.items()
        if str(row.get("source_hypothesis_id") or "").strip() in aliases
        or bool(
            aliases.intersection(
                _string_values(row.get("source_hypothesis_aliases"))
            )
        )
        or any(
            obligation_id == f"obligation:hypothesis:{alias}"
            for alias in aliases
        )
    ]
    return matches[0] if len(matches) == 1 else ""


def _ensure_claim_obligation(
    state: HostTargetLoopState,
    claim: Mapping[str, Any],
    *,
    requested_obligation_id: str,
) -> str:
    """Bind a model claim to typed work, creating the missing obligation once.

    Claim submission is an intent to test one concrete surface/mechanism. A
    model can use a stale hypothesis alias or omit the id after reading the
    current state; rejecting that as an unbounded contract repair loses valid
    work. Resolve by semantic identity first, then materialize one obligation
    from the model-authored claim. The Judge still decides its truth.
    """

    exact_requested = requested_obligation_id in state.obligations
    claim_for_resolution = dict(claim)
    if exact_requested:
        exact_row = dict(state.obligations[requested_obligation_id])
        if not str(exact_row.get("claim") or "").strip():
            model_claim_text = str(claim.get("claim") or "").strip()
            if model_claim_text:
                exact_row["claim"] = model_claim_text
                state.obligations[requested_obligation_id] = exact_row
        source_hypothesis_id = str(
            exact_row.get("source_hypothesis_id") or ""
        ).strip()
        source_hypothesis = next(
            (
                dict(row)
                for row in state.hypotheses
                if isinstance(row, Mapping)
                and str(row.get("id") or "").strip() == source_hypothesis_id
            ),
            {},
        )
        # A hypothesis and its first claim can be emitted in one model turn.
        # The hypothesis may omit transport fields while the claim names them
        # explicitly. Backfill only missing obligation fields; an explicit
        # conflict remains fail-closed below.
        for key in ("target", "method", "parameter"):
            claim_value = str(claim_for_resolution.get(key) or "").strip()
            obligation_value = str(exact_row.get(key) or "").strip()
            if (
                claim_value
                and not str(source_hypothesis.get(key) or "").strip()
                and key in {"method", "parameter"}
                and (key == "method" or not obligation_value)
            ):
                # ``GET`` and an empty parameter are materialization defaults,
                # not observations. Let a claim's observed subject replace those
                # defaults while preserving genuinely declared transport fields.
                exact_row[key] = claim_value
                state.obligations[requested_obligation_id] = exact_row
            if claim_value and not obligation_value:
                exact_row[key] = claim_value
                state.obligations[requested_obligation_id] = exact_row
        if source_hypothesis_id and any(
            not str(source_hypothesis.get(key) or "").strip()
            and str(exact_row.get(key) or "").strip()
            for key in ("target", "method", "parameter")
        ):
            # The claim and obligation must not acquire a more precise request
            # subject while the source hypothesis retains a different/default
            # one. Keep all three ledger projections on the observed identity.
            for hypothesis in state.hypotheses:
                if not isinstance(hypothesis, dict):
                    continue
                if str(hypothesis.get("id") or "").strip() != source_hypothesis_id:
                    continue
                for key in ("target", "method", "parameter"):
                    if (
                        not str(source_hypothesis.get(key) or "").strip()
                        and str(exact_row.get(key) or "").strip()
                    ):
                        hypothesis[key] = exact_row.get(key)
                break
        for key in ("target", "method", "parameter"):
            if not str(claim_for_resolution.get(key) or "").strip():
                claim_for_resolution[key] = exact_row.get(key) or ""
        claim_identity = _hypothesis_semantic_identity(claim_for_resolution)
        obligation_identity = _hypothesis_semantic_identity(exact_row)
        if (
            claim_identity is not None
            and obligation_identity is not None
            and claim_identity != obligation_identity
            and claim_identity[:2] == obligation_identity[:2]
            and claim_identity[3] == obligation_identity[3]
        ):
            submitted_parameters = _surface_parameter_tokens(
                claim_identity[2]
            )
            exact_parameters = _surface_parameter_tokens(
                obligation_identity[2]
            )
            if exact_parameters and exact_parameters.issubset(
                submitted_parameters
            ):
                # A model often submits the whole form-field set while the
                # falsifiable obligation names one sink parameter. The exact
                # obligation remains authoritative; control/submit companions
                # do not create a different proof identity.
                claim_for_resolution["parameter"] = exact_row.get("parameter") or ""
                claim_identity = _hypothesis_semantic_identity(
                    claim_for_resolution
                )
        if (
            claim_identity is not None
            and obligation_identity is not None
            and claim_identity != obligation_identity
            and claim_identity[:3] == obligation_identity[:3]
            and _claim_classes_are_related(
                claim_identity[3],
                obligation_identity[3],
            )
        ):
            # The exact obligation owns the canonical class. Preserve its class
            # while accepting the model's more specific/less specific wording;
            # the Judge still evaluates the submitted evidence and report text.
            claim_for_resolution["claim_class"] = obligation_identity[3]
            claim_identity = _hypothesis_semantic_identity(claim_for_resolution)
        if (
            claim_identity is not None
            and obligation_identity is not None
            and claim_identity != obligation_identity
        ):
            raise ValueError(
                "claim_obligation_semantic_mismatch:"
                f"{requested_obligation_id}:expected="
                f"{json.dumps(obligation_identity, ensure_ascii=False)}:submitted="
                f"{json.dumps(claim_identity, ensure_ascii=False)}"
            )
    resolved = _resolve_obligation_reference(
        state,
        requested_obligation_id,
        claim_for_resolution,
    )
    if resolved:
        return _coalesce_open_claim_alias(
            state,
            resolved,
            claim_for_resolution,
        )
    claim_class = canonical_class_name(
        claim.get("claim_class") or claim.get("class") or claim.get("category")
    )
    if not claim_class and str(claim.get("effect_kind") or "").strip():
        claim_class = "custom_" + str(claim.get("effect_kind")).strip().lower()
    target = _canonical_endpoint(claim.get("target") or claim.get("url"))
    if not claim_class or not target:
        return ""
    method = str(claim.get("method") or "GET").strip().upper()
    parameter = str(claim.get("parameter") or claim.get("param") or "").strip()
    semantic = _hypothesis_semantic_identity(
        {
            "claim_class": claim_class,
            "target": target,
            "method": method,
            "parameter": parameter,
        }
    )
    matches = [
        obligation_id
        for obligation_id, row in state.obligations.items()
        if isinstance(row, Mapping)
        and _hypothesis_semantic_identity(row) == semantic
    ]
    open_revision_matches = [
        obligation_id
        for obligation_id in matches
        if obligation_id.startswith("obligation:claim-revision:")
        and str(state.obligations[obligation_id].get("status") or "").strip().lower()
        not in _TERMINAL_OBLIGATION_STATUSES
    ]
    if len(open_revision_matches) == 1:
        return open_revision_matches[0]
    open_matches = [
        obligation_id
        for obligation_id in matches
        if str(state.obligations[obligation_id].get("status") or "").strip().lower()
        not in _TERMINAL_OBLIGATION_STATUSES
    ]
    if not requested_obligation_id and len(open_matches) == 1:
        return open_matches[0]
    if len(matches) == 1:
        return matches[0]

    report_fields_for_claim = (
        claim.get("report_fields")
        if isinstance(claim.get("report_fields"), Mapping)
        else claim.get("report")
        if isinstance(claim.get("report"), Mapping)
        else {}
    )
    claim_text = str(
        claim.get("claim")
        or report_fields_for_claim.get("description")
        or report_fields_for_claim.get("title")
        or ""
    ).strip()
    if not claim_text:
        return ""
    raw_hypothesis_id = str(
        claim.get("hypothesis_id")
        or claim.get("source_hypothesis_id")
        or claim.get("claim_id")
        or ""
    ).strip()
    hypothesis_id = raw_hypothesis_id or (
        "claim_"
        + hashlib.sha256(
            "\x1f".join((claim_class, target, method, parameter)).encode("utf-8")
        ).hexdigest()[:20]
    )
    obligation_id = f"obligation:hypothesis:{hypothesis_id}"
    if any(
        str(row.get("source_hypothesis_id") or "") == hypothesis_id
        for row in state.obligations.values()
        if isinstance(row, Mapping)
    ):
        return obligation_id if obligation_id in state.obligations else ""
    if not any(
        str(row.get("id") or row.get("hypothesis_id") or "") == hypothesis_id
        for row in state.hypotheses
        if isinstance(row, Mapping)
    ):
        state.hypotheses.append(
            {
                "id": hypothesis_id,
                "claim": claim_text,
                "claim_class": claim_class,
                "effect_kind": effect_kind_for_claim(claim),
                "target": target,
                "method": method,
                "parameter": parameter,
                "status": "testing",
                "source_kind": "claim_submission",
                "evidence_refs": _string_values(
                    claim.get("evidence_refs") or claim.get("evidence_ref")
                ),
                "evidence_criteria": _string_values(
                    claim.get("evidence_criteria")
                ),
                "falsification_criteria": _string_values(
                    claim.get("falsification_criteria")
                ),
                "required_evidence_kinds": _string_values(
                    claim.get("required_evidence_kinds")
                ),
                "one_of_evidence_kinds": _string_values(
                    claim.get("one_of_evidence_kinds")
                ),
                "evidence_shape": str(claim.get("evidence_shape") or "").strip(),
            }
        )
    state.obligations[obligation_id] = {
        "id": obligation_id,
        "source_hypothesis_id": hypothesis_id,
        "claim": claim_text,
        "claim_class": claim_class,
        "effect_kind": effect_kind_for_claim(claim),
        "claim_kind": _canonical_claim_kind(claim.get("claim_kind")),
        "target": target,
        "method": method,
        "parameter": parameter,
        "status": "ready_for_claim",
        "evidence_refs": _string_values(
            claim.get("evidence_refs") or claim.get("evidence_ref")
        ),
        "report_fields": _normalize_report_fields(
            claim.get("report_fields") or claim.get("report")
        ),
        "required_evidence_kinds": _string_values(
            claim.get("required_evidence_kinds")
        ),
        "one_of_evidence_kinds": _string_values(
            claim.get("one_of_evidence_kinds")
        ),
        "evidence_shape": str(claim.get("evidence_shape") or "").strip(),
        "reason": "materialized from the model's submitted claim",
    }
    return obligation_id


def _deferred_claim_identity(claim: Mapping[str, Any]) -> tuple[str, str, str, str, str]:
    return (
        str(claim.get("obligation_id") or claim.get("obligation_ref") or "").strip(),
        canonical_class_name(claim.get("claim_class") or claim.get("class")),
        _canonical_endpoint(claim.get("target") or claim.get("endpoint")),
        str(claim.get("method") or "").strip().upper(),
        str(claim.get("parameter") or claim.get("param") or "").strip().casefold(),
    )


def _remember_deferred_claim(
    state: HostTargetLoopState,
    claim: Mapping[str, Any],
    *,
    reason: str,
) -> None:
    """Keep a model-authored claim durable while its proof lane is incomplete."""

    identity = _deferred_claim_identity(claim)
    if not any(identity):
        return
    report_fields = claim.get("report_fields") or claim.get("report") or {}
    draft = {
        "identity": list(identity),
        "obligation_id": identity[0],
        "claim_class": identity[1],
        "target": identity[2],
        "method": identity[3],
        "parameter": str(
            claim.get("parameter") or claim.get("param") or ""
        ).strip(),
        "claim": _bounded_text(str(claim.get("claim") or ""), limit=600),
        "evidence_refs": _string_values(
            claim.get("evidence_refs") or claim.get("evidence_ref")
        )[:12],
        "claim_kind": _canonical_claim_kind(
            claim.get("claim_kind") or claim.get("kind")
        ),
        "report_fields": (
            {
                str(key): _bounded_text(str(value), limit=500)
                for key, value in report_fields.items()
            }
            if isinstance(report_fields, Mapping)
            else {}
        ),
        "reason": _bounded_text(reason, limit=360),
        "turn_index": state.turn_index,
    }
    retained = [
        dict(row)
        for row in state.deferred_claim_drafts
        if isinstance(row, Mapping)
        and tuple(row.get("identity") or ()) != identity
    ]
    retained.append(draft)
    state.deferred_claim_drafts = retained[-16:]


def _clear_deferred_claim(
    state: HostTargetLoopState,
    claim: Mapping[str, Any],
) -> None:
    identity = _deferred_claim_identity(claim)
    state.deferred_claim_drafts = [
        dict(row)
        for row in state.deferred_claim_drafts
        if isinstance(row, Mapping)
        and tuple(row.get("identity") or ()) != identity
    ]


def _coalesce_open_claim_alias(
    state: HostTargetLoopState,
    obligation_id: str,
    claim: Mapping[str, Any],
) -> str:
    """Fold same-surface rephrasing submissions before they reach the Judge."""

    requested = state.obligations.get(obligation_id)
    if not isinstance(requested, Mapping):
        return obligation_id
    if bool(requested.get("revision_required")) or str(
        requested.get("source_obligation_id") or ""
    ).strip():
        # A revision is intentionally a new, narrower proposition. Coalescing it
        # with the broad source obligation would discard the corrected claim
        # before the Judge and re-impose the source claim's unsupported impact.
        # R116 therefore lost otherwise-proven authenticated file inclusion and
        # source-viewer traversal through this pre-Judge alias gate.
        return obligation_id
    requested_status = str(requested.get("status") or "").strip().lower()
    if requested_status in _JUDGE_ONLY_OBLIGATION_STATUSES and not bool(
        requested.get("retry_open")
    ):
        return obligation_id
    source_id = str(requested.get("source_hypothesis_id") or "").strip()
    source = next(
        (
            row
            for row in state.hypotheses
            if isinstance(row, Mapping)
            and str(row.get("id") or "").strip() == source_id
        ),
        {},
    )
    requested_claim = {
        **dict(requested),
        "claim": str(
            requested.get("claim")
            or source.get("claim")
            or claim.get("claim")
            or ""
        ).strip(),
    }
    candidates: list[tuple[int, int, str, Mapping[str, Any]]] = []
    for index, (candidate_id, row) in enumerate(state.obligations.items()):
        if candidate_id == obligation_id or not isinstance(row, Mapping):
            continue
        candidate_status = str(row.get("status") or "").strip().lower()
        terminal = (
            candidate_status in _JUDGE_ONLY_OBLIGATION_STATUSES
            and not bool(row.get("retry_open"))
        )
        if terminal and candidate_status != "accepted":
            continue
        if not _claims_share_surface(requested_claim, row):
            continue
        if not _hypothesis_claims_are_rephrasing(requested_claim, row):
            continue
        rank = (
            0
            if candidate_status == "accepted"
            else 1
            if candidate_status == "ready_for_claim"
            else 2
        )
        candidates.append((rank, index, candidate_id, row))
    if not candidates:
        return obligation_id
    _rank, _index, canonical_id, canonical = min(candidates)
    canonical_status = str(canonical.get("status") or "").strip().lower()
    merged_refs = list(
        dict.fromkeys(
            (
                *_string_values(canonical.get("evidence_refs")),
                *_string_values(requested.get("evidence_refs")),
                *_string_values(claim.get("evidence_refs") or claim.get("evidence_ref")),
            )
        )
    )[-24:]
    state.obligations[canonical_id] = {
        **dict(canonical),
        "evidence_refs": merged_refs,
        "source_hypothesis_aliases": list(
            dict.fromkeys(
                (
                    *_string_values(canonical.get("source_hypothesis_aliases")),
                    source_id,
                    str(requested.get("source_hypothesis_id") or ""),
                )
            )
        ),
    }
    state.obligations[obligation_id] = {
        **dict(requested),
        "status": "not_attempted",
        "retry_open": False,
        "duplicate_of": canonical_id,
        "decided_by": "pre_judge_alias_gate",
        "reason": (
            "Same-surface rephrasing of existing obligation "
            f"{canonical_id}; evidence was merged before judging."
        ),
        "evidence_refs": merged_refs,
    }
    if source_id:
        for hypothesis in state.hypotheses:
            if not isinstance(hypothesis, dict):
                continue
            if str(hypothesis.get("id") or "").strip() != source_id:
                continue
            hypothesis["duplicate_of"] = canonical_id
            if canonical_status == "accepted":
                hypothesis["status"] = "accepted"
                hypothesis["matched_terminal_obligation_id"] = canonical_id
            break
    if canonical_status == "accepted":
        _record_claim_revision_requirement(
            state,
            canonical,
            status="accepted",
            verdict={"evidence_refs": merged_refs},
        )
    state.memory.append(
        {
            "kind": "pre_judge_claim_alias_merged",
            "duplicate_obligation_id": obligation_id,
            "canonical_obligation_id": canonical_id,
        }
    )
    return canonical_id


def _observed_claim_subject(
    state: HostTargetLoopState,
    claim: Mapping[str, Any],
) -> tuple[str, str]:
    """Infer a request subject only when the observed inputs are unambiguous."""

    target = _canonical_endpoint(claim.get("target") or claim.get("url"))
    claim_class = canonical_class_name(
        claim.get("claim_class") or claim.get("class") or claim.get("category")
    )
    if not target or not claim_class:
        return "", ""
    # A cookie/session weakness binds to a cookie scope and target origin, not
    # to an arbitrary form parameter discovered on that origin. Inferring a
    # parameter here created a second R111 weak-session identity and let an
    # accepted cookie finding be retried as a different obligation.
    if claim_class in {"weak_session", "session_management"}:
        return "", ""
    subjects: list[tuple[str, str]] = []
    methods: set[str] = set()
    for hint in infer_mechanism_requirements(
        getattr(state, "input_points", ()) or ()
    ):
        if canonical_class_name(hint.get("class")) != claim_class:
            continue
        unit = hint.get("unit") if isinstance(hint.get("unit"), Mapping) else {}
        if _canonical_endpoint(unit.get("endpoint")) != target:
            continue
        method = str(unit.get("method") or "").strip().upper()
        parameter = str(unit.get("name") or "").strip()
        if method:
            methods.add(method)
            if parameter:
                subjects.append((method, parameter))
    if not methods:
        return "", ""
    report_fields = (
        claim.get("report_fields")
        if isinstance(claim.get("report_fields"), Mapping)
        else claim.get("report")
        if isinstance(claim.get("report"), Mapping)
        else {}
    )
    proof_methods = {
        item.upper()
        for item in re.findall(
            r"\b(GET|POST|PUT|PATCH|DELETE)\b",
            str(report_fields.get("poc") or ""),
            re.IGNORECASE,
        )
    }
    requested_method = str(claim.get("method") or "").strip().upper()
    chosen_methods = proof_methods & methods
    if len(chosen_methods) != 1 and requested_method in methods:
        chosen_methods = {requested_method}
    if (
        len(chosen_methods) != 1
        and len(methods) == 1
        and requested_method in {"", "GET"}
    ):
        # GET is the materialization default, so a blank/default claim can be
        # corrected to the sole observed method. An explicit non-GET request is
        # never rewritten merely because an unrelated hint used another method.
        chosen_methods = methods
    if len(chosen_methods) != 1:
        return "", ""
    chosen_method = next(iter(chosen_methods))
    parameters = {
        parameter
        for method, parameter in subjects
        if method == chosen_method and parameter
    }
    if not parameters:
        return chosen_method, ""
    if len(parameters) != 1:
        # Several parameters on one route is not enough information to name the
        # sink. Keep the transport method, but require the evidence/model to
        # identify the exact parameter.
        return chosen_method, ""
    return chosen_method, next(iter(parameters))


def _bind_claim_to_evidence_opportunity(
    state: HostTargetLoopState,
    claim: dict[str, Any],
    reference: str,
) -> bool:
    """Bind a claim authored directly from a durable evidence opportunity."""

    prefix = "opportunity:"
    if not reference.startswith(prefix):
        return False
    opportunity_id = reference[len(prefix) :].strip()
    exact_matches = [
        dict(row)
        for row in state.evidence_opportunities
        if isinstance(row, Mapping)
        and str(row.get("opportunity_id") or "").strip() == opportunity_id
    ]
    matches = exact_matches or [
        dict(row)
        for row in state.evidence_opportunities
        if isinstance(row, Mapping)
        and opportunity_id
        and str(row.get("opportunity_id") or "").strip().endswith(
            opportunity_id
        )
    ]
    if len(matches) != 1:
        raise ValueError(
            "claim_requires_known_evidence_opportunity:"
            f"{opportunity_id or '<empty>'}"
        )
    opportunity = matches[0]
    resolved_opportunity_id = str(
        opportunity.get("opportunity_id") or opportunity_id
    ).strip()
    claim_refs = set(
        _string_values(claim.get("evidence_refs") or claim.get("evidence_ref"))
    )
    opportunity_refs = set(_string_values(opportunity.get("evidence_refs")))
    opportunity_target = _canonical_endpoint(opportunity.get("target"))
    claim_target = _canonical_endpoint(claim.get("target") or claim.get("url"))
    if claim_target and opportunity_target and claim_target != opportunity_target:
        raise ValueError(
            "claim_evidence_opportunity_mismatch:"
            f"{opportunity_id}:target"
        )
    if not claim_refs and opportunity_refs:
        # Naming the exact durable opportunity is already an unambiguous
        # evidence binding. Requiring the model to copy opaque evidence ids
        # back into the claim created avoidable claim-repair loops and could
        # turn a valid claim into an empty verification queue.
        claim_refs.update(sorted(opportunity_refs)[:16])
        claim["evidence_refs"] = list(claim_refs)
        state.memory.append(
            {
                "kind": "claim_evidence_bound_from_exact_opportunity",
                "opportunity_id": resolved_opportunity_id,
                "evidence_ref_count": len(claim_refs),
                "turn_index": state.turn_index,
            }
        )
    if not claim_refs.intersection(opportunity_refs):
        claim_class = canonical_class_name(
            claim.get("claim_class") or claim.get("class")
        )
        augmented_refs = _augment_auth_context_evidence_refs(
            state,
            claim_class=claim_class,
            target=claim_target or opportunity_target,
            evidence_refs=claim_refs,
        )
        if augmented_refs:
            claim_refs.update(augmented_refs)
            claim["evidence_refs"] = sorted(claim_refs)
        lane_error = _missing_claim_lane_evidence(
            state,
            claim_class=claim_class,
            claim_kind=str(claim.get("claim_kind") or claim.get("kind") or "finding"),
            claim_text=_claim_preflight_text(claim),
            effect_kind=str(claim.get("effect_kind") or ""),
            target=claim_target or opportunity_target,
            evidence_refs=claim_refs,
            claim_goal="prove",
            contract={
                "method": str(claim.get("method") or "").strip().upper(),
                "effect_kind": str(claim.get("effect_kind") or ""),
            },
        )
        claim_has_target_fact = any(
            isinstance(fact, Mapping)
            and set(_string_values(fact.get("evidence_refs"))).intersection(claim_refs)
            and _canonical_endpoint(fact.get("target"))
            == (claim_target or opportunity_target)
            for fact in state.evidence_facts
        )
        if claim_refs and not lane_error:
            # A durable opportunity is a mechanism/target handle, not a closed
            # set of artifact ids. The model may have produced stronger evidence
            # after the opportunity was created. Accept it only when the proof
            # lane contract validates the new target-bound evidence, then merge
            # those refs so later turns see the same binding.
            merged_refs = list(
                dict.fromkeys((*sorted(opportunity_refs), *sorted(claim_refs)))
            )[-16:]
            ref_index = dict(opportunity.get("evidence_ref_fact_kinds") or {})
            atom_groups = list(opportunity.get("evidence_atom_groups") or ())
            for fact in state.evidence_facts:
                if not isinstance(fact, Mapping):
                    continue
                fact_refs = set(_string_values(fact.get("evidence_refs")))
                matched_refs = sorted(fact_refs.intersection(claim_refs))
                kind = str(fact.get("kind") or "").strip()
                if not matched_refs or not kind:
                    continue
                for reference in matched_refs:
                    ref_index[reference] = sorted(
                        {*_string_values(ref_index.get(reference)), kind}
                    )
                group = {"kind": kind, "evidence_refs": matched_refs}
                if group not in atom_groups:
                    atom_groups.append(group)
            updated_opportunity = {
                **opportunity,
                "target": opportunity_target or claim_target,
                "evidence_refs": merged_refs,
                "evidence_ref_fact_kinds": ref_index,
                "evidence_atom_groups": atom_groups,
            }
            state.evidence_opportunities = [
                updated_opportunity
                if str(row.get("opportunity_id") or "").strip()
                == resolved_opportunity_id
                else row
                for row in state.evidence_opportunities
                if isinstance(row, Mapping)
            ]
            opportunity_refs.update(claim_refs)
        elif claim_refs and claim_has_target_fact and lane_error:
            raise ValueError(
                "claim_lane_evidence_missing:"
                + json.dumps(
                    {
                        "deferred_claims": [
                            {
                                "obligation_id": f"opportunity:{resolved_opportunity_id}",
                                "reason": lane_error,
                            }
                        ]
                    },
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
            )
        else:
            expected_preview = ",".join(sorted(opportunity_refs)[:4])
            submitted_preview = ",".join(sorted(claim_refs)[:4])
            raise ValueError(
                "claim_evidence_opportunity_mismatch:"
                f"{opportunity_id}:claim_evidence_is_not_bound:"
                f"expected={_bounded_text(expected_preview, limit=520)}:"
                f"submitted={_bounded_text(submitted_preview, limit=520)}"
            )
    claim["target"] = claim_target or opportunity_target
    opportunity_method = str(opportunity.get("method") or "").strip().upper()
    if not str(claim.get("method") or "").strip() and opportunity_method:
        claim["method"] = opportunity_method
    if not str(claim.get("parameter") or claim.get("param") or "").strip():
        parameter = str(
            opportunity.get("parameter") or opportunity.get("param") or ""
        ).strip()
        if parameter:
            claim["parameter"] = parameter
    claim["source_opportunity_id"] = resolved_opportunity_id
    return True


def _canonical_endpoint(value: Any) -> str:
    """Stable endpoint identity for discovery, visitation and prompt paging."""

    text = str(value or "").strip()
    # Some accepted claims bind a source route to the landed artifact with
    # ``source -> result``.  The surface identity is the source route; keeping
    # the arrow made an accepted file-upload claim fail to close its input
    # applicability record.
    if _LANDED_ARTIFACT_SEPARATOR in text:
        text = text.split(_LANDED_ARTIFACT_SEPARATOR, 1)[0].strip()
    if not text:
        return ""
    try:
        parsed = urlparse(text)
        # ``urlparse`` defers port validation until ``parsed.port`` is read.
        # Shell URL templates such as ``http://host:9100$u`` parse as an
        # authority but have no valid port. They are command text, not a
        # discovered target endpoint, and must not poison surface coverage.
        _ = parsed.port
    except ValueError:
        return ""
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return ""
    # Tool output often contains local paths next to the target response.
    # Those are evidence locations, not routes on the target.  Resolving them
    # against the target origin creates fake endpoints and poisons coverage.
    path = parsed.path or "/"
    normalized_path = f"{path.rstrip('/')}/"
    if path.startswith(_LOCAL_FILESYSTEM_PREFIXES) or any(
        marker in normalized_path for marker in _LOCAL_FILESYSTEM_MARKERS
    ):
        return ""
    # Autoindex links, strings and documentation snippets also contain route
    # templates such as ``/*``.  A wildcard is not a concrete target endpoint
    # and cannot be "visited" or reviewed as one.
    if any(token in path for token in ("*", "{", "}")):
        return ""
    endpoint = (
        f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        f"{parsed.path or '/'}"
    ).rstrip("/") or f"{parsed.scheme.lower()}://{parsed.netloc.lower()}/"
    if non_surface_endpoint_reason(endpoint):
        return ""
    return endpoint


def _is_static_source_target(url: str) -> bool:
    """Whether a URL serves source/config bytes rather than an executable route.

    Static backups can contain words such as ``MySQL`` or ``root:x:0:0:`` as
    examples. Treating those bytes as proof of SQL execution or file readback
    creates false obligations. A real effect must be exercised through a live
    application route, not inferred from a disclosed source artifact.
    """

    try:
        path = urlparse(str(url or "").strip()).path.lower()
    except ValueError:
        return False
    return bool(path) and path.endswith(_STATIC_SOURCE_PATH_SUFFIXES)


def _origin_key(value: Any) -> tuple[str, str, int] | None:
    try:
        parsed = urlparse(str(value or "").strip())
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return None
        port = int(parsed.port or (443 if parsed.scheme == "https" else 80))
    except ValueError:
        # Tool commands can contain shell URL templates such as
        # ``http://host:9100$u``.  ``urlparse`` accepts the authority but the
        # lazy ``port`` property rejects the unexpanded suffix.  Candidate
        # text that cannot form an origin is simply not target surface; it must
        # never abort the persistent Host session.
        return None
    return (parsed.scheme.lower(), parsed.hostname.lower(), port)


def _is_placeholder_endpoint(value: Any) -> bool:
    """Whether a route is an unresolved all-caps rendering token, not surface."""

    endpoint = _canonical_endpoint(value)
    if not endpoint:
        return False
    return is_placeholder_surface_endpoint(endpoint)


def _normalize_input_location(value: Any) -> str:
    location = str(value or "").strip().lower().replace("-", "_")
    if ":" in location:
        location = location.split(":", 1)[0].strip()
    return {
        "body": "body_form",
        "form": "body_form",
        "body_form": "body_form",
        "multipart": "upload",
        "file": "upload",
        "json": "body_json",
        "body_json": "body_json",
        "url": "query",
        "query": "query",
        "header": "headers",
        "headers": "headers",
        "cookie": "cookie",
        "path": "path",
        "path_param": "path",
    }.get(location, location)


def _normalize_report_fields(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    normalized: dict[str, Any] = {}
    for key in _REPORT_FIELD_KEYS:
        item = value.get(key)
        if key == "cvss":
            if isinstance(item, Mapping):
                normalized[key] = {
                    "score": item.get("score"),
                    "vector": _bounded_text(item.get("vector") or "", limit=240),
                }
            elif item not in (None, ""):
                normalized[key] = _bounded_text(item, limit=240)
        elif isinstance(item, (int, float, bool)) or item is not None:
            text = _bounded_text(
                item or "",
                limit=_REPORT_FIELD_LIMITS.get(key, 800),
            ).strip()
            if text:
                normalized[key] = text
    if str(normalized.get("risk_level") or "").strip().lower() == "severity":
        normalized.pop("risk_level", None)
    if "risk_level" in normalized:
        normalized["risk_level"] = str(normalized["risk_level"]).strip().lower()
    return normalized


def _claim_report_class_consistency_error(
    claim_class: Any,
    report_fields: Mapping[str, Any],
) -> str:
    """Reject a structured CWE that proves a different claim class."""

    normalized_claim_class = canonical_class_name(claim_class)
    if not normalized_claim_class or normalized_claim_class in {
        "custom",
        "unclassified",
        "unknown",
    }:
        return ""
    cwe_text = str(report_fields.get("cwe") or "").strip()
    match = re.search(r"\bCWE[-_ ]?(\d+)\b", cwe_text, flags=re.IGNORECASE)
    if not match:
        return ""
    cwe_class = canonical_class_name(f"cwe_{match.group(1)}")
    if not cwe_class or cwe_class == f"cwe_{match.group(1)}":
        return ""
    if cwe_class == normalized_claim_class:
        return ""
    return (
        "claim_class_report_cwe_mismatch:"
        f"{normalized_claim_class}:{cwe_class}"
    )


def _input_unit_key(row: Mapping[str, Any]) -> tuple[str, str, str, str]:
    method = str(row.get("method") or "GET").strip().upper()
    location = _normalize_input_location(row.get("location"))
    if method == "GET" and location == "body_form":
        # A GET form serializes fields in the query string.  Treating the same
        # field as both ``body_form`` and ``query`` doubled r61's review and
        # coverage identities.
        location = "query"
    return (
        _canonical_endpoint(row.get("endpoint")),
        method,
        location,
        str(row.get("name") or "").strip(),
    )


def _input_semantic_key(row: Mapping[str, Any]) -> tuple[str, str, str, str]:
    """Identity for inventory/review dedupe while retaining the exact field case."""

    endpoint, method, location, name = _input_unit_key(row)
    return (endpoint, method, location, name.casefold())


def _input_point_evidence_rank(row: Mapping[str, Any]) -> tuple[int, int, int, int]:
    """Prefer evidence-bound, typed inventory rows over model-only aliases."""

    return (
        1 if str(row.get("source_ref") or "").strip() else 0,
        1 if str(row.get("tool_id") or "").strip() else 0,
        1 if str(row.get("declared_type") or "").strip() else 0,
        1 if str(row.get("sample") or "").strip() else 0,
    )


def _bounded_inventory_rows(
    state: HostTargetLoopState,
    *,
    kind: str,
    rows: Iterable[Any],
    limit: int,
) -> list[dict[str, Any]]:
    ordered = [dict(row) for row in rows if isinstance(row, Mapping)]
    overflow = max(0, len(ordered) - limit)
    if overflow:
        state.inventory_overflow[kind] = (
            int(state.inventory_overflow.get(kind) or 0) + overflow
        )
    return ordered[-limit:]


def _normalize_input_point(row: Mapping[str, Any]) -> dict[str, Any] | None:
    key = _input_unit_key(row)
    if not all(key) or not is_valid_input_name(key[3]):
        return None
    return {
        "endpoint": key[0],
        "method": key[1],
        "location": key[2],
        "name": key[3],
        "declared_type": _bounded_text(row.get("declared_type") or "", limit=80),
        "required": bool(row.get("required")),
        "is_token": bool(row.get("is_token")),
        "sample": _bounded_text(row.get("sample") or "", limit=200),
        "source_ref": _bounded_text(row.get("source_ref") or "", limit=300),
        "tool_id": _bounded_text(row.get("tool_id") or "", limit=120),
        "source_kind": _bounded_text(row.get("source_kind") or "", limit=80),
    }


def _merge_input_points(
    state: HostTargetLoopState,
    rows: Iterable[Any],
    *,
    target: str = "",
) -> int:
    merged: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for row in state.input_points:
        if not isinstance(row, Mapping):
            continue
        normalized = _normalize_input_point(row)
        if normalized is not None:
            key = _input_semantic_key(normalized)
            existing = merged.get(key)
            if existing is None or _input_point_evidence_rank(
                normalized
            ) > _input_point_evidence_rank(existing):
                merged[key] = normalized
    added = 0
    for raw in rows:
        if not isinstance(raw, Mapping):
            continue
        row = _normalize_input_point(raw)
        if row is None:
            continue
        if target and _origin_key(row["endpoint"]) != _origin_key(target):
            continue
        key = _input_semantic_key(row)
        existing = merged.get(key)
        if existing is None:
            merged[key] = row
            added += 1
        else:
            preferred, fallback = (
                (row, existing)
                if _input_point_evidence_rank(row)
                > _input_point_evidence_rank(existing)
                else (existing, row)
            )
            merged[key] = {
                **fallback,
                **{
                    name: value
                    for name, value in preferred.items()
                    if value not in ("", False, None)
                },
                "name": str(preferred.get("name") or fallback.get("name") or "").strip(),
            }
    state.input_points = _bounded_inventory_rows(
        state,
        kind="input_points",
        rows=merged.values(),
        limit=_MAX_INPUT_POINTS,
    )
    return added


def _merge_discovered_endpoints(
    state: HostTargetLoopState,
    rows: Iterable[Any],
    *,
    target: str = "",
) -> int:
    merged = {
        _canonical_endpoint(row.get("endpoint")): dict(row)
        for row in state.discovered_endpoints
        if isinstance(row, Mapping)
        and _canonical_endpoint(row.get("endpoint"))
        and not _is_placeholder_endpoint(row.get("endpoint"))
    }
    added = 0
    for raw in rows:
        if not isinstance(raw, Mapping):
            continue
        endpoint = _canonical_endpoint(raw.get("endpoint") or raw.get("url"))
        if (
            not endpoint
            or _is_placeholder_endpoint(endpoint)
            or (target and _origin_key(endpoint) != _origin_key(target))
        ):
            continue
        if endpoint not in merged:
            added += 1
        existing = merged.get(endpoint, {})
        merged[endpoint] = {
            **existing,
            "endpoint": endpoint,
            "method": str(raw.get("method") or "GET").strip().upper(),
            "source_ref": _bounded_text(
                raw.get("source_ref") or existing.get("source_ref") or "",
                limit=300,
            ),
            "tool_id": _bounded_text(
                raw.get("tool_id") or existing.get("tool_id") or "",
                limit=120,
            ),
            "source_kind": _bounded_text(
                raw.get("source_kind") or existing.get("source_kind") or "",
                limit=120,
            ),
            "derivation_reason": _bounded_text(
                raw.get("derivation_reason")
                or existing.get("derivation_reason")
                or "",
                limit=480,
            ),
            "priority": _bounded_text(
                raw.get("priority") or existing.get("priority") or "",
                limit=40,
            ),
        }
    state.discovered_endpoints = _bounded_inventory_rows(
        state,
        kind="discovered_endpoints",
        rows=merged.values(),
        limit=_MAX_DISCOVERED_ENDPOINTS,
    )
    return added


def _merge_target_resource_updates(
    state: HostTargetLoopState,
    rows: Iterable[Any],
) -> int:
    """Merge model/tool-observed non-endpoint resources into durable state."""

    target_state = dict(state.target_state)
    existing = {
        str(row.get("resource_id") or ""): dict(row)
        for row in target_state.get("target_resources") or ()
        if isinstance(row, Mapping) and str(row.get("resource_id") or "").strip()
    }
    allowed_kinds = {
        "file",
        "service",
        "session",
        "state_object",
        "async_job",
        "callback",
        "dependency",
        "cloud_resource",
        "binary_module",
        "data_store",
        "identity_provider",
        "unknown",
    }
    added = 0
    for raw in rows:
        if not isinstance(raw, Mapping):
            continue
        kind = str(raw.get("kind") or raw.get("resource_kind") or "").strip().lower()
        if kind not in allowed_kinds:
            raise ValueError(f"unsupported_target_resource_kind:{kind or 'missing'}")
        external_id = str(
            raw.get("external_id")
            or raw.get("resource_id")
            or raw.get("id")
            or raw.get("locator")
            or ""
        ).strip()
        locator = str(
            raw.get("locator") or raw.get("url") or raw.get("target") or external_id
        ).strip()
        if not external_id or not locator:
            raise ValueError("target_resource_requires_identity_and_locator")
        resource_id = str(raw.get("resource_id") or f"{kind}:{external_id}").strip()
        if resource_id not in existing:
            added += 1
        existing[resource_id] = {
            **existing.get(resource_id, {}),
            "resource_id": resource_id,
            "external_id": external_id,
            "kind": kind,
            "locator": locator,
            "label": _bounded_text(
                raw.get("label") or raw.get("name") or "", limit=240
            ),
            "data_class": _bounded_text(raw.get("data_class") or "", limit=160),
            "sensitive": bool(raw.get("sensitive")),
            "dynamic": bool(raw.get("dynamic", kind in {"async_job", "callback"})),
            "evidence_refs": _string_values(
                raw.get("evidence_refs") or raw.get("evidence_ref")
            )[:12],
            "metadata": (
                dict(raw.get("metadata"))
                if isinstance(raw.get("metadata"), Mapping)
                else {}
            ),
        }
    target_state["target_resources"] = list(existing.values())[
        -_MAX_TARGET_GRAPH_RECORDS:
    ]
    state.target_state = target_state
    return added


def _merge_target_relation_updates(
    state: HostTargetLoopState,
    rows: Iterable[Any],
) -> int:
    target_state = dict(state.target_state)
    existing = {
        str(row.get("relation_id") or ""): dict(row)
        for row in target_state.get("target_relations") or ()
        if isinstance(row, Mapping) and str(row.get("relation_id") or "").strip()
    }
    added = 0
    for raw in rows:
        if not isinstance(raw, Mapping):
            continue
        source_id = str(raw.get("source_id") or raw.get("source") or "").strip()
        target_id = str(raw.get("target_id") or raw.get("target") or "").strip()
        if not source_id or not target_id:
            raise ValueError("target_relation_requires_source_and_target")
        relation_id = str(
            raw.get("relation_id")
            or f"relation:{source_id}:{target_id}:{raw.get('kind') or ''}"
        ).strip()
        if relation_id not in existing:
            added += 1
        existing[relation_id] = {
            **existing.get(relation_id, {}),
            "relation_id": relation_id,
            "source_id": source_id,
            "target_id": target_id,
            "kind": str(raw.get("kind") or "unknown").strip().lower(),
            "evidence_refs": _string_values(raw.get("evidence_refs"))[:12],
        }
    target_state["target_relations"] = list(existing.values())[
        -_MAX_TARGET_GRAPH_RECORDS:
    ]
    state.target_state = target_state
    return added


def _merge_target_flow_updates(
    state: HostTargetLoopState,
    rows: Iterable[Any],
) -> int:
    target_state = dict(state.target_state)
    existing = {
        str(row.get("flow_id") or ""): dict(row)
        for row in target_state.get("data_flows") or ()
        if isinstance(row, Mapping) and str(row.get("flow_id") or "").strip()
    }
    added = 0
    for raw in rows:
        if not isinstance(raw, Mapping):
            continue
        source_id = str(
            raw.get("source_resource_id") or raw.get("source") or ""
        ).strip()
        sink_id = str(raw.get("sink_resource_id") or raw.get("sink") or "").strip()
        if not source_id or not sink_id:
            raise ValueError("target_flow_requires_source_and_sink")
        flow_id = str(raw.get("flow_id") or f"flow:{source_id}:{sink_id}").strip()
        if flow_id not in existing:
            added += 1
        existing[flow_id] = {
            **existing.get(flow_id, {}),
            "flow_id": flow_id,
            "source_resource_id": source_id,
            "sink_resource_id": sink_id,
            "kind": str(raw.get("kind") or "data").strip().lower(),
            "data_class": _bounded_text(raw.get("data_class") or "", limit=160),
            "evidence_refs": _string_values(raw.get("evidence_refs"))[:12],
        }
    target_state["data_flows"] = list(existing.values())[
        -_MAX_TARGET_GRAPH_RECORDS:
    ]
    state.target_state = target_state
    return added


def _coverage_ledger_signature(state: HostTargetLoopState) -> str:
    """Stable fingerprint for record_state progress, not volatile reasoning."""

    return json.dumps(
        {
            "input_points": state.input_points,
            "discovered_endpoints": state.discovered_endpoints,
            "surface_review_records": state.surface_review_records,
            "deferred_coverage_records": state.deferred_coverage_records,
            "applicability_records": state.applicability_records,
            "target_resources": state.target_state.get("target_resources") or (),
            "target_relations": state.target_state.get("target_relations") or (),
            "data_flows": state.target_state.get("data_flows") or (),
        },
        ensure_ascii=False,
        sort_keys=True,
        default=str,
    )


def _typed_work_ledger_signature(state: HostTargetLoopState) -> str:
    """Typed work that can legitimately advance without changing coverage."""

    return json.dumps(
        {
            "hypotheses": state.hypotheses,
            "obligations": state.obligations,
            "source_usage": state.source_usage,
        },
        ensure_ascii=False,
        sort_keys=True,
        default=str,
    )


def _has_model_session_source_attribution(state: HostTargetLoopState) -> bool:
    """Whether used capability sources have one explicit session disposition."""

    used = {
        str(kind).strip().lower()
        for kind in state.source_tools_used
        if str(kind).strip()
    }.intersection({"skill", "knowledge", "external_mcp"})
    if not used:
        return True
    return any(
        isinstance(row, Mapping)
        and str(row.get("scope") or "claim").strip().lower() == "session"
        and str(row.get("decided_by") or "model").strip().lower() == "model"
        and (
            _string_values(row.get("sources"))
            or str(row.get("no_source_reason") or "").strip()
        )
        for row in state.source_usage
    )


def _remaining_coverage_gap_count(state: HostTargetLoopState) -> int:
    """Return the canonical settlement debt count.

    Finish routing, budget settlement, terminal consistency and the acceptance
    scorecard must not each re-assemble a slightly different frontier.  The
    single reading below owns that definition.
    """

    return int(settlement_reading(state)["debt_count"])


def _surface_focus_from_turn(turn: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract normalized HTTP surfaces targeted by this tool batch."""

    surfaces: list[str] = []
    for raw in turn.get("tool_calls") or ():
        if not isinstance(raw, Mapping):
            continue
        arguments = raw.get("arguments")
        function = raw.get("function")
        if arguments is None and isinstance(function, Mapping):
            arguments = function.get("arguments")
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments)
            except (TypeError, ValueError):
                arguments = {}
        if not isinstance(arguments, Mapping):
            continue
        function_name = str(
            function.get("name")
            if isinstance(function, Mapping)
            else (raw.get("name") or raw.get("tool_id") or "")
        ).strip()
        if function_name == "tool_call":
            nested = arguments.get("arguments")
            if isinstance(nested, str):
                try:
                    nested = json.loads(nested)
                except (TypeError, ValueError):
                    nested = {}
            if isinstance(nested, Mapping):
                arguments = nested
        request_stages = [arguments]
        request_stages.extend(
            stage
            for key in (
                "baseline",
                "change",
                "rollback",
                "readback",
                "post_change_readback",
            )
            if isinstance((stage := arguments.get(key)), Mapping)
        )
        for request in request_stages:
            for key in ("url", "target", "url_template", "csrf_url"):
                endpoint = _canonical_endpoint(request.get(key))
                if endpoint:
                    surfaces.append(endpoint)
            urls = request.get("urls_or_hosts")
            if isinstance(urls, (list, tuple)):
                for value in urls:
                    endpoint = _canonical_endpoint(value)
                    if endpoint:
                        surfaces.append(endpoint)
    return tuple(dict.fromkeys(surfaces))


def _update_surface_focus(
    state: HostTargetLoopState,
    turn: Mapping[str, Any],
) -> None:
    explicit_current = set(_surface_focus_from_turn(turn))
    current = set(explicit_current)
    required_switch = {
        str(item)
        for item in state.budget.get("exploration_switch_required_surfaces") or ()
        if str(item)
    }
    if required_switch:
        repair_active = bool(state.budget.get("claim_repair_active"))
        if repair_active or not explicit_current:
            # Evidence reads, artifact inspection and claim-repair work do not
            # choose a new target surface.  They must not be counted as a
            # fairness violation merely because the last explicit request was
            # the saturated surface.  Keep the switch obligation pending until
            # the next explicit target action.
            state.budget["exploration_fairness_exempt_count"] = (
                _non_negative_int(
                    state.budget.get("exploration_fairness_exempt_count")
                )
                + 1
            )
            state.budget["exploration_fairness_last_exemption"] = (
                "claim_repair" if repair_active else "non_target_evidence_step"
            )
        elif explicit_current <= required_switch:
            state.budget["exploration_fairness_violation_count"] = (
                _non_negative_int(
                    state.budget.get("exploration_fairness_violation_count")
                )
                + 1
            )
            state.budget.pop("exploration_switch_required_surfaces", None)
        elif explicit_current - required_switch:
            state.budget["exploration_switch_completed_count"] = (
                _non_negative_int(
                    state.budget.get("exploration_switch_completed_count")
                )
                + 1
            )
            state.budget.pop("exploration_switch_required_surfaces", None)
    previous = set(state.last_surface_targets)
    if not current:
        # Evidence inspection and capability lookup continue the last surface's
        # focus.  Otherwise an alternating probe/resource_read repair sequence
        # resets the streak to zero and can never trigger the fairness gate.
        current = previous
    streaks: dict[str, int] = {}
    for surface in current:
        streaks[surface] = (
            int(state.surface_focus_streaks.get(surface) or 0) + 1
            if surface in previous
            else 1
        )
    state.surface_focus_streaks = streaks
    state.last_surface_targets = sorted(current)


def exploration_frontier(state: HostTargetLoopState) -> dict[str, Any]:
    """Model-facing breadth read model; it never selects a vulnerability class."""

    unreviewed = unreviewed_applicability_units(state, limit=None)
    unvisited = unvisited_surface_endpoints(state, limit=None)
    unresolved = unresolved_coverage_requirements(state)
    uncovered = uncovered_candidate_inputs(state)
    unresolved_reviews = unresolved_surface_reviews(state, limit=None)
    open_ids = set(open_obligation_ids(state))
    unresolved_mutations = [
        row
        for row in state.durable_mutations
        if isinstance(row, Mapping)
        and str(row.get("cleanup_status") or "").lower() != "verified"
    ]
    by_surface: dict[tuple[str, str], dict[str, Any]] = {}

    def _surface_entry(
        endpoint: str,
        mechanism_class: str = "",
    ) -> dict[str, Any]:
        normalized_mechanism = (
            canonical_class_name(mechanism_class)
            or str(mechanism_class or "").strip().lower()
        )
        return by_surface.setdefault(
            (endpoint, normalized_mechanism),
            {"endpoint": endpoint, "reasons": []},
        )

    def _observed_csp_sources(endpoint: str) -> list[str]:
        sources: list[str] = []
        for fact in state.evidence_facts:
            if not isinstance(fact, Mapping) or str(
                fact.get("kind") or ""
            ) != "csp_policy_observation":
                continue
            if _canonical_endpoint(fact.get("target")) != endpoint:
                continue
            details = fact.get("details")
            if isinstance(details, Mapping):
                sources.extend(
                    _string_values(details.get("allowed_script_sources"))
                )
        return list(dict.fromkeys(sources))[:16]
    for row in unvisited:
        endpoint = _canonical_endpoint(row.get("endpoint") if isinstance(row, Mapping) else row)
        if endpoint:
            entry = _surface_entry(endpoint)
            entry["reasons"].append("unvisited_endpoint")
            entry["method"] = str(row.get("method") or "GET").upper()
            entry["source_kind"] = str(row.get("source_kind") or "")
            entry["priority"] = str(row.get("priority") or "")
            entry["frontier_priority"] = _non_negative_int(
                row.get("frontier_priority")
            )
            entry["frontier_reasons"] = list(
                _string_values(row.get("frontier_reasons"))
            )[:8]
    for row in unreviewed:
        endpoint = _canonical_endpoint(row.get("endpoint") if isinstance(row, Mapping) else "")
        if endpoint:
            entry = _surface_entry(endpoint)
            entry["reasons"].append("unreviewed_input")
    for row in unresolved:
        unit = row.get("unit") if isinstance(row, Mapping) else {}
        endpoint = _canonical_endpoint(
            unit.get("endpoint") if isinstance(unit, Mapping) else ""
        )
        if endpoint:
            entry = _surface_entry(
                endpoint,
                str(row.get("class") or ""),
            )
            entry["reasons"].append("unresolved_model_requirement")
            unit_method = str(
                unit.get("method") if isinstance(unit, Mapping) else ""
            ).strip().upper()
            unit_name = str(
                unit.get("name") if isinstance(unit, Mapping) else ""
            ).strip()
            unit_location = str(
                unit.get("location") if isinstance(unit, Mapping) else ""
            ).strip()
            unit_row = {
                "method": unit_method or "GET",
                "location": unit_location,
                "name": unit_name,
            }
            entry.setdefault("units", [])
            if unit_row not in entry["units"]:
                entry["units"].append(unit_row)
            contract = proof_lane_contract(
                str(row.get("class") or ""),
                effect_kind=str(row.get("effect_kind") or ""),
            )
            if bool(contract.get("verified_change_readback_rollback_required")):
                entry["requires_state_transaction"] = True
                entry["reasons"].append("state_transaction_proof_required")
            mechanism_class = canonical_class_name(row.get("class"))
            entry["mechanism_class"] = mechanism_class
            entry["effect_kind"] = str(row.get("effect_kind") or "")
            entry["method"] = unit_method or str(row.get("method") or "GET").upper()
            if mechanism_class == "xss":
                csp_sources = _observed_csp_sources(endpoint)
                if csp_sources:
                    entry["policy_constraints"] = {
                        "allowed_script_sources": csp_sources,
                    }
            if unit_name and (
                not entry.get("parameter")
                or (
                    mechanism_class == "brute_force"
                    and unit_name.casefold() in _CREDENTIAL_SECRET_FIELDS
                )
            ):
                entry["parameter"] = unit_name
            entry["evidence_shape"] = str(contract.get("evidence_shape") or "")
            entry["candidate_tools"] = list(
                _string_values(contract.get("candidate_tools"))
            )[:6]
            entry["methodology_skill_refs"] = list(
                _string_values(contract.get("methodology_skill_refs"))
            )[:4]
    for row in uncovered:
        endpoint = _canonical_endpoint(row.get("target") if isinstance(row, Mapping) else "")
        if endpoint:
            entry = _surface_entry(
                endpoint,
                str(row.get("class") or ""),
            )
            entry["reasons"].append("unproven_candidate_input")
    for row in unresolved_reviews:
        endpoint = _canonical_endpoint(row.get("endpoint"))
        if endpoint:
            entry = _surface_entry(endpoint)
            entry["reasons"].append("blocked_surface_review")
    for obligation_id, obligation in state.obligations.items():
        if obligation_id not in open_ids or not isinstance(obligation, Mapping):
            continue
        endpoint = _canonical_endpoint(obligation.get("target"))
        if endpoint:
            entry = _surface_entry(
                endpoint,
                str(obligation.get("claim_class") or ""),
            )
            entry["reasons"].append("open_obligation")
    for row in unresolved_mutations:
        for endpoint in _durable_mutation_endpoints(row.get("endpoints") or ()):
            entry = _surface_entry(endpoint, "state_change")
            entry["reasons"].append("unresolved_durable_mutation")
            entry["requires_state_transaction"] = True
            entry.setdefault("mechanism_class", "state_change")
            entry.setdefault("effect_kind", "state_change")
            entry.setdefault(
                "evidence_shape",
                "baseline, mutation, independent readback, compensating rollback, and same-path restoration readback",
            )
            entry.setdefault(
                "candidate_tools",
                ["http_state_change_workflow", "curl_http_probe"],
            )
    credential_units_by_endpoint: dict[str, list[dict[str, Any]]] = {}
    for raw_unit in state.input_points:
        if not isinstance(raw_unit, Mapping):
            continue
        endpoint = _canonical_endpoint(raw_unit.get("endpoint"))
        name = str(raw_unit.get("name") or "").strip()
        if (
            not endpoint
            or name.casefold() not in (
                _CREDENTIAL_USER_FIELDS | _CREDENTIAL_SECRET_FIELDS
            )
        ):
            continue
        unit = {
            "method": str(raw_unit.get("method") or "GET").strip().upper(),
            "location": str(raw_unit.get("location") or "").strip(),
            "name": name,
        }
        rows = credential_units_by_endpoint.setdefault(endpoint, [])
        if unit not in rows:
            rows.append(unit)
    for (endpoint, mechanism_class), entry in by_surface.items():
        if mechanism_class not in {"auth", "brute_force", "default_credentials"}:
            continue
        peer_units = credential_units_by_endpoint.get(endpoint) or []
        if peer_units:
            entry["units"] = list(peer_units)
            secret = next(
                (
                    str(unit.get("name") or "")
                    for unit in peer_units
                    if str(unit.get("name") or "").casefold()
                    in _CREDENTIAL_SECRET_FIELDS
                ),
                "",
            )
            if secret:
                entry["parameter"] = secret
    saturated = {
        endpoint: count
        for endpoint, count in state.surface_focus_streaks.items()
        if int(count) >= 3
    }
    open_hypothesis_surfaces = {
        _canonical_endpoint(row.get("target"))
        for row in state.hypotheses
        if isinstance(row, Mapping)
        and str(row.get("status") or "").strip().lower()
        in {"testing", "validated", "ready_for_claim", "verifying"}
    }
    debt_rows = []
    for (_endpoint, _mechanism), row in by_surface.items():
        debt_rows.append(
            {
                "endpoint": _endpoint,
                "reasons": list(dict.fromkeys(row["reasons"])),
                "currently_proving": _endpoint in open_hypothesis_surfaces,
                "focus_saturated": _endpoint in saturated,
                **{
                    key: row[key]
                    for key in (
                        "mechanism_class",
                        "effect_kind",
                        "method",
                        "parameter",
                        "units",
                        "source_kind",
                        "priority",
                        "frontier_priority",
                        "frontier_reasons",
                        "policy_constraints",
                        "evidence_shape",
                        "candidate_tools",
                        "methodology_skill_refs",
                    )
                    if row.get(key)
                },
                **(
                    {"requires_state_transaction": True}
                    if row.get("requires_state_transaction")
                    else {}
                ),
            }
        )
    debt_rows.sort(
        key=lambda row: (
            row["focus_saturated"],
            row["currently_proving"],
            not bool(row.get("requires_state_transaction")),
            row["endpoint"],
        )
    )

    def _configuration_or_diagnostic_surface(row: Mapping[str, Any]) -> bool:
        _priority, reasons = surface_frontier_priority(
            str(row.get("endpoint") or ""),
            method=str(row.get("method") or "GET"),
        )
        return any(
            reason.startswith("configuration_or_diagnostic_surface")
            for reason in reasons
        )

    recommended = [
        row
        for row in debt_rows
        if not row["focus_saturated"] and not row["currently_proving"]
    ][:8]
    mandatory_state = [
        row
        for row in debt_rows
        if row.get("requires_state_transaction") and not row["currently_proving"]
    ]
    mandatory_config = [
        row
        for row in debt_rows
        if _configuration_or_diagnostic_surface(row)
        and not row["currently_proving"]
        and row not in mandatory_state
    ]
    mandatory_closure = (mandatory_state + mandatory_config)[:6]
    mandatory_closure = [
        {
            "endpoint": row["endpoint"],
            "reasons": row["reasons"],
            "requires_state_transaction": bool(
                row.get("requires_state_transaction")
            ),
            **{
                key: row[key]
                for key in (
                    "mechanism_class",
                    "effect_kind",
                    "method",
                    "parameter",
                    "units",
                    "source_kind",
                    "priority",
                    "frontier_priority",
                    "frontier_reasons",
                    "policy_constraints",
                    "evidence_shape",
                    "candidate_tools",
                    "methodology_skill_refs",
                )
                if row.get(key)
            },
            **(
                {"preferred_auth_modes": ["anonymous", "none"]}
                if _configuration_or_diagnostic_surface(row)
                else {}
            ),
        }
        for row in mandatory_closure
    ]
    def _high_value_proof_debt(row: Mapping[str, Any]) -> bool:
        mechanism_class = str(row.get("mechanism_class") or "").strip().lower()
        if mechanism_class in {"xss", "brute_force", "auth"}:
            return True
        if (
            str(row.get("priority") or "").strip().lower() == "high"
            or _non_negative_int(row.get("frontier_priority")) >= 90
        ):
            # Evidence-bound namespace and parent-directory derivations remain
            # visible proof surfaces until the target itself answers.
            return True
        priority, reasons = surface_frontier_priority(
            str(row.get("endpoint") or ""),
            method=str(row.get("method") or "GET"),
        )
        del priority  # ranking is not a completion decision; reasons are.
        return _configuration_or_diagnostic_surface(row) or any(
            reason.startswith(
                (
                    "file_or_artifact_boundary",
                    "command_or_process_boundary",
                )
            )
            for reason in reasons
        )

    high_value_proof_surfaces = [
        {
            "endpoint": row["endpoint"],
            "reasons": row["reasons"],
            **{
                key: row[key]
                for key in (
                    "mechanism_class",
                    "effect_kind",
                    "method",
                    "parameter",
                    "units",
                    "source_kind",
                    "priority",
                    "frontier_priority",
                    "frontier_reasons",
                    "policy_constraints",
                    "evidence_shape",
                    "candidate_tools",
                    "methodology_skill_refs",
                )
                if row.get(key)
            },
            **(
                {"preferred_auth_modes": ["anonymous", "none"]}
                if _configuration_or_diagnostic_surface(row)
                else {}
            ),
        }
        for row in debt_rows
        if _high_value_proof_debt(row)
        and not row["currently_proving"]
    ][:12]
    capability_proof_surfaces = [
        {
            "endpoint": row["endpoint"],
            "reasons": row["reasons"],
            **{
                key: row[key]
                for key in (
                    "mechanism_class",
                    "effect_kind",
                    "method",
                    "parameter",
                    "units",
                    "source_kind",
                    "priority",
                    "frontier_priority",
                    "frontier_reasons",
                    "policy_constraints",
                    "evidence_shape",
                    "candidate_tools",
                    "methodology_skill_refs",
                )
                if row.get(key)
            },
            **(
                {"preferred_auth_modes": ["anonymous", "none"]}
                if _configuration_or_diagnostic_surface(row)
                else {}
            ),
        }
        for row in debt_rows
        if (
            _high_value_proof_debt(row)
            or str(row.get("mechanism_class") or "").strip().lower() == "sqli"
        )
        and not row["currently_proving"]
    ][:16]
    debt_count = (
        len(unreviewed)
        + len(unvisited)
        + len(unresolved)
        + len(uncovered)
        + len(unresolved_reviews)
        + len(open_ids)
        + len(unresolved_mutations)
    )
    proof_turn_limit = _non_negative_int(state.budget.get("max_turns"))
    # Begin convergence in the final quarter, not the final fifth. Historical
    # runs reached the advisory window with six or more blocking debt items and
    # then exhausted the settlement tail before evidence triage/mutation cleanup
    # could finish. The earlier runway does not close low-value surfaces; it only
    # asks the Agent to stop opening unrelated work before the hard proof limit.
    closure_turn = max(1, (proof_turn_limit * 3 + 3) // 4) if proof_turn_limit else 0
    return {
        "debt_count": debt_count,
        "unreviewed_input_count": len(unreviewed),
        "unvisited_endpoint_count": len(unvisited),
        "unresolved_requirement_count": len(unresolved),
        "unproven_candidate_input_count": len(uncovered),
        "unresolved_surface_review_count": len(unresolved_reviews),
        "open_obligation_count": len(open_ids),
        "unresolved_durable_mutation_count": len(unresolved_mutations),
        "focus_streaks": dict(sorted(saturated.items())),
        "focus_saturation_limit": 3,
        "switch_recommended": bool(debt_rows) and bool(saturated),
        "closure_window": bool(
            closure_turn and state.turn_index >= closure_turn and debt_count
        ),
        "closure_turn": closure_turn,
        "switch_completed_count": _non_negative_int(
            state.budget.get("exploration_switch_completed_count")
        ),
        "fairness_violation_count": _non_negative_int(
            state.budget.get("exploration_fairness_violation_count")
        ),
        "fairness_exempt_count": _non_negative_int(
            state.budget.get("exploration_fairness_exempt_count")
        ),
        "fairness_last_exemption": str(
            state.budget.get("exploration_fairness_last_exemption") or ""
        ),
        "recommended_surfaces": recommended,
        **(
            {
                "mandatory_closure_surfaces": mandatory_closure,
                "mandatory_closure_count": len(mandatory_closure),
            }
            if mandatory_closure
            else {}
        ),
        **(
            {
                "high_value_proof_surfaces": high_value_proof_surfaces,
                "high_value_proof_count": len(high_value_proof_surfaces),
            }
            if high_value_proof_surfaces
            else {}
        ),
        **(
            {
                "capability_proof_surfaces": capability_proof_surfaces,
                "capability_proof_count": len(capability_proof_surfaces),
            }
            if capability_proof_surfaces
            else {}
        ),
        "policy": (
            "When switch_recommended is true, do not spend another non-repair turn "
            "on a saturated surface. Select from recommended_surfaces or persist a "
            "target-bound disposition/narrowing. Derive tests from observed trust "
            "boundaries, input transport, response interpretation, identity scope and "
            "server-side state changes. This is breadth scheduling, not a fixed "
            "vulnerability-class checklist."
            + (
                " Closure-window target actions prioritize mandatory state-transaction "
                "surfaces; evidence reads are exempt."
                if mandatory_closure
                else ""
            )
            + (
                " Client-execution and bounded-credential surfaces require their "
                "registered proof lane before settlement."
                if high_value_proof_surfaces
                else ""
            )
        ),
    }


def _append_exploration_switch_checkpoint(state: HostTargetLoopState) -> None:
    frontier = exploration_frontier(state)
    if not frontier["switch_recommended"] or not frontier["recommended_surfaces"]:
        return
    signature = json.dumps(
        [frontier["focus_streaks"], frontier["recommended_surfaces"]],
        sort_keys=True,
    )
    if state.budget.get("exploration_checkpoint_signature") == signature:
        return
    state.transcript.append(
        _guidance_transcript_message(
            {
                "kind": "exploration_switch_checkpoint",
                "reason": "one surface has consumed three consecutive tool turns",
                "frontier": frontier,
                "instruction": (
                    "Choose at least one recommended surface for the next evidence step "
                    "unless an active claim repair has a target-bound reason to continue."
                ),
            }
        )
    )
    state.budget["exploration_checkpoint_signature"] = signature
    state.budget["exploration_switch_required_surfaces"] = list(
        frontier["focus_streaks"]
    )


_MANDATORY_PROOF_MECHANISM_ORDER = {
    "state_change": 0,
    "file_upload": 1,
    "csrf": 2,
    "brute_force": 3,
    "auth": 4,
    "xss": 5,
    "sqli": 6,
    "path_traversal": 7,
}


def _mandatory_proof_rank(row: Mapping[str, Any]) -> tuple[int, str, str]:
    mechanism = canonical_class_name(row.get("mechanism_class"))
    if (
        not mechanism
        and str(row.get("source_kind") or "").strip()
        in {"upload_parent_namespace", "directory_index_parent"}
    ):
        return (2, _canonical_endpoint(row.get("endpoint")), mechanism)
    return (
        _MANDATORY_PROOF_MECHANISM_ORDER.get(mechanism, 6),
        _canonical_endpoint(row.get("endpoint")),
        mechanism,
    )


def _mandatory_proof_rows(frontier: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return the compact proof queue that outranks generic breadth debt."""

    rows: list[dict[str, Any]] = []
    positions: dict[tuple[str, str], int] = {}
    for row in (
        *(frontier.get("mandatory_closure_surfaces") or ()),
        *(
            frontier.get("capability_proof_surfaces")
            or frontier.get("high_value_proof_surfaces")
            or ()
        ),
    ):
        if not isinstance(row, Mapping):
            continue
        endpoint = _canonical_endpoint(row.get("endpoint"))
        if not endpoint:
            continue
        mechanism = str(row.get("mechanism_class") or "").strip().lower()
        identity = (endpoint, mechanism)
        reasons = list(_string_values(row.get("reasons")))[:6]
        position = positions.get(identity)
        if position is not None:
            # Multiple lifecycle projections can describe the same mechanism at
            # the same endpoint with different reasons. Repeating it consumed
            # the bounded proof queue and made one contract look like several
            # independent obligations (R170 had 35 debt rows for a much smaller
            # distinct surface set).
            existing = rows[position]
            existing["reasons"] = sorted(
                {*_string_values(existing.get("reasons")), *reasons}
            )[:6]
            for key in (
                "method",
                "parameter",
                "units",
                "source_kind",
                "priority",
                "policy_constraints",
                "effect_kind",
                "evidence_shape",
                "candidate_tools",
                "methodology_skill_refs",
            ):
                value = row.get(key)
                if existing.get(key) in (None, "", [], {}) and value not in (
                    None,
                    "",
                    [],
                    {},
                ):
                    existing[key] = value
            continue
        compact = {
            "endpoint": endpoint,
            "mechanism_class": mechanism,
            "reasons": reasons,
        }
        for key in (
            "method",
            "parameter",
            "units",
            "source_kind",
            "priority",
            "policy_constraints",
            "effect_kind",
            "evidence_shape",
            "candidate_tools",
            "methodology_skill_refs",
        ):
            value = row.get(key)
            if value not in (None, "", [], {}):
                compact[key] = value
        if mechanism == "state_change":
            compact["action_contract"] = dict(
                _STATE_CHANGE_PROOF_ACTION_CONTRACT
            )
        elif mechanism == "csrf":
            compact["action_contract"] = dict(
                _CSRF_STATE_CHANGE_PROOF_ACTION_CONTRACT
            )
        elif mechanism == "brute_force":
            compact["action_contract"] = dict(
                _BOUNDED_CREDENTIAL_PROOF_ACTION_CONTRACT
            )
        elif mechanism == "sqli":
            compact["action_contract"] = dict(
                _SQL_DATA_ACCESS_PROOF_ACTION_CONTRACT
            )
        elif mechanism == "xss":
            action_contract = dict(_BROWSER_EXECUTION_PROOF_ACTION_CONTRACT)
            policy_constraints = compact.get("policy_constraints")
            if isinstance(policy_constraints, Mapping):
                action_contract["policy_constraints"] = dict(
                    policy_constraints
                )
            method = str(compact.get("method") or "GET").strip().upper()
            parameter = str(compact.get("parameter") or "").strip()
            if method in {"POST", "PUT", "PATCH"} and parameter:
                template = browser_action_template(parameter)
                action_contract.update(
                    {
                        "method": method,
                        "parameter": parameter,
                        "parameter_selector": template["parameter_selector"],
                        "submit_selector": template["submit_selector"],
                        "required_action_kinds": template[
                            "required_action_kinds"
                        ],
                    }
                )
            elif method == "GET" and parameter:
                action_contract.update(
                    {
                        "method": method,
                        "parameter": parameter,
                        "required_action_kinds": ["expect"],
                    }
                )
            compact["action_contract"] = action_contract
        elif "http_state_change_workflow" in (
            _string_values(compact.get("candidate_tools"))
        ):
            compact["action_contract"] = dict(
                _STATE_CHANGE_PROOF_ACTION_CONTRACT
            )
        elif str(compact.get("priority") or "").strip().lower() == "high":
            compact["action_contract"] = dict(
                _HTTP_SURFACE_PROBE_ACTION_CONTRACT
            )
        positions[identity] = len(rows)
        rows.append(compact)
    ordered = sorted(rows, key=_mandatory_proof_rank)[:12]
    for index, row in enumerate(ordered, start=1):
        row["priority_rank"] = index
    return ordered


def _mandatory_proof_deadline_phase(
    state: HostTargetLoopState,
    *,
    proof_limit: int,
) -> str:
    """Return the stable deadline band for cached proof guidance."""

    if proof_limit <= 0:
        return "open"
    ratio = max(0.0, min(1.0, state.turn_index / proof_limit))
    if ratio >= 0.875:
        return "critical"
    if ratio >= 0.75:
        return "urgent"
    if ratio >= 0.5:
        return "frontload"
    return "open"


def _append_mandatory_proof_checkpoint(
    state: HostTargetLoopState,
    rows: list[dict[str, Any]],
) -> None:
    """Keep observed proof lanes ahead of optional breadth and triage work."""

    if not rows:
        return
    proof_limit = _non_negative_int(state.budget.get("max_turns"))
    deadline_phase = _mandatory_proof_deadline_phase(
        state,
        proof_limit=proof_limit,
    )
    remaining_turns = (
        max(0, proof_limit - _non_negative_int(state.turn_index))
        if proof_limit
        else None
    )
    deadline_rows = [
        {
            **row,
            **(
                {
                    "proof_deadline_turn": proof_limit,
                    "proof_turns_remaining": remaining_turns,
                    "deadline_phase": deadline_phase,
                }
                if proof_limit
                else {}
            ),
        }
        for row in rows
    ]
    signature_rows = [
        {
            key: value
            for key, value in row.items()
            if key != "proof_turns_remaining"
        }
        for row in deadline_rows
    ]
    signature = hashlib.sha256(
        json.dumps(
            {
                "rows": signature_rows,
                "deadline_phase": deadline_phase,
                "proof_deadline_turn": proof_limit,
            },
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        ).encode("utf-8")
    ).hexdigest()
    state.budget["mandatory_proof_required_surfaces"] = [
        str(row.get("endpoint") or "") for row in rows
    ]
    state.budget["mandatory_proof_required_details"] = deadline_rows
    state.budget["mandatory_proof_deadline_phase"] = deadline_phase
    if proof_limit:
        state.budget["mandatory_proof_deadline_turn"] = proof_limit
        state.budget["mandatory_proof_turns_remaining"] = remaining_turns
    if str(state.budget.get("mandatory_proof_checkpoint_signature") or "") == signature:
        return
    state.transcript.append(
        _guidance_transcript_message(
            {
                "kind": "mandatory_proof_checkpoint",
                "surfaces": deadline_rows,
                "proof_window": {
                    "deadline_turn": proof_limit or None,
                    "turns_remaining": remaining_turns,
                    "deadline_phase": deadline_phase,
                },
                "instruction": (
                    "Observed mechanism proof outranks generic breadth and evidence triage. "
                    "Work surfaces in priority_rank order; if one is blocked, record "
                    "the exact blocker and advance to the next ranked surface. "
                    "Use the exact tool_contract in proof_frontier. Durable writes and stored "
                    "client execution must use http_state_change_workflow with change, "
                    "post_change_readback, effect_probe when needed, rollback and restoration "
                    "readback; browser fill/click alone is not a state-change proof. For "
                    "credential repetition use an array payloads value containing at least "
                    "five invalid controls and one already-known valid control. Do not open the "
                    "same artifact more than twice; use typed facts or wait for target mutation. "
                    "If a browser action already succeeded, do not replay it unchanged."
                    + (
                        " The proof deadline is now urgent: start no optional breadth "
                        "work until these required contracts are proved or have a "
                        "target-bound terminal disposition. If an action is impossible "
                        "under policy, record the exact blocker before tools freeze."
                        if deadline_phase in {"urgent", "critical"}
                        else ""
                    )
                ),
                "cache_policy": "append_only_volatile_tail",
            }
        )
    )
    state.budget["mandatory_proof_checkpoint_signature"] = signature


def _prepare_turn_guidance(state: HostTargetLoopState) -> None:
    """Give ready proof priority over optional breadth checkpoints."""

    ready_obligations, ready_opportunities = claim_ready_ids(state)
    if ready_obligations or ready_opportunities:
        # Durable breadth debt remains canonical, but a completed proof must be
        # converted before the platform injects a competing fairness request.
        state.budget["proof_priority_active"] = True
        state.budget["proof_priority_ready_obligation_ids"] = list(
            ready_obligations
        )
        state.budget["proof_priority_ready_opportunity_ids"] = list(
            ready_opportunities
        )
        state.budget.pop("exploration_switch_required_surfaces", None)
        state.budget.pop("coverage_lane_required_candidates", None)
        signature = hashlib.sha256(
            json.dumps(
                {
                    "obligations": list(ready_obligations),
                    "opportunities": list(ready_opportunities),
                },
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()
        if state.budget.get("ready_claim_batch_signature") != signature:
            obligation_ids = list(ready_obligations)
            opportunity_ids = list(ready_opportunities)
            state.transcript.append(
                _guidance_transcript_message(
                    {
                        "kind": "ready_claim_batch_checkpoint",
                        "ready_obligation_count": len(obligation_ids),
                        "ready_opportunity_count": len(opportunity_ids),
                        "ready_obligation_ids": obligation_ids[:3],
                        "ready_opportunity_ids": opportunity_ids[:3],
                        "additional_obligation_count": max(0, len(obligation_ids) - 3),
                        "additional_opportunity_count": max(0, len(opportunity_ids) - 3),
                        "instruction": (
                            "Submit the complete ready finding batch now. Exact current IDs "
                            "and evidence are in current_target_state; let the independent "
                            "Judge return one verdict per submission."
                        ),
                    }
                )
            )
            state.budget["ready_claim_batch_signature"] = signature
        # A ready claim must not suppress the breadth lane indefinitely. The
        # current turn may focus on the exact claim batch, but the aged surface
        # frontier still needs a compact checkpoint so the model cannot spend
        # the entire proof tail converting one repeatedly repaired mechanism.
        # The coverage checkpoint owns no target action; it only keeps aged
        # endpoint/input/mechanism debt visible.
        _append_coverage_lane_checkpoint(state)
        return
    state.budget.pop("proof_priority_active", None)
    state.budget.pop("proof_priority_ready_obligation_ids", None)
    state.budget.pop("proof_priority_ready_opportunity_ids", None)
    state.budget.pop("ready_claim_batch_signature", None)
    retry_candidates = [
        dict(row)
        for row in state.target_state.get("authenticated_retry_candidates") or ()
        if isinstance(row, Mapping)
    ]
    retry_signature = hashlib.sha256(
        json.dumps(retry_candidates, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    if retry_candidates and state.budget.get("authenticated_retry_signature") != retry_signature:
        state.transcript.append(
            _guidance_transcript_message(
                {
                    "kind": "authenticated_retry_candidates",
                    "candidates": retry_candidates[:32],
                    "instruction": (
                        "A reusable authenticated session exists. Re-observe each listed "
                        "endpoint with the attached session before treating its earlier "
                        "redirect or 401/403 response as covered. These are candidate "
                        "surfaces, not findings."
                    ),
                }
            )
        )
        state.budget["authenticated_retry_signature"] = retry_signature
    elif not retry_candidates:
        state.budget.pop("authenticated_retry_signature", None)
    frontier = exploration_frontier(state)
    mandatory_proof = _mandatory_proof_rows(frontier)
    if mandatory_proof:
        # Generic fairness, surface-review and endpoint-visit guidance remains
        # canonical debt, but it must not displace a proof lane already grounded
        # in observed state-changing or client-execution semantics.
        _append_coverage_closure_checkpoint(state)
        _append_mandatory_proof_checkpoint(state, mandatory_proof)
        state.budget.pop("exploration_switch_required_surfaces", None)
        state.budget.pop("coverage_lane_required_candidates", None)
        return
    state.budget.pop("mandatory_proof_required_surfaces", None)
    state.budget.pop("mandatory_proof_required_details", None)
    state.budget.pop("mandatory_proof_deadline_phase", None)
    state.budget.pop("mandatory_proof_deadline_turn", None)
    state.budget.pop("mandatory_proof_turns_remaining", None)
    state.budget.pop("mandatory_proof_checkpoint_signature", None)
    _append_exploration_switch_checkpoint(state)
    _append_coverage_lane_checkpoint(state)
    _append_coverage_closure_checkpoint(state)


def _coverage_candidate_key(candidate: Mapping[str, Any]) -> str:
    unit = (
        candidate.get("unit")
        if isinstance(candidate.get("unit"), Mapping)
        else {}
    )
    return "|".join(
        (
            str(candidate.get("kind") or "mechanism").strip().lower(),
            canonical_class_name(candidate.get("class")),
            _canonical_endpoint(
                unit.get("endpoint") or candidate.get("endpoint")
            ).casefold(),
            str(unit.get("method") or candidate.get("method") or "GET").strip().upper(),
            str(unit.get("location") or "").strip().lower(),
            subject_key(unit.get("name") or candidate.get("name")),
        )
    )


def _compact_coverage_checkpoint_candidate(
    candidate: Mapping[str, Any],
) -> dict[str, Any]:
    """Keep the actionable identity without replaying the full proof lane."""

    unit = (
        candidate.get("unit")
        if isinstance(candidate.get("unit"), Mapping)
        else {}
    )
    lane = (
        candidate.get("proof_lane")
        if isinstance(candidate.get("proof_lane"), Mapping)
        else {}
    )
    compact = {
        "kind": _bounded_text(candidate.get("kind") or "mechanism", limit=40),
        "class": _bounded_text(
            canonical_class_name(candidate.get("class")),
            limit=80,
        ),
        "endpoint": _bounded_text(unit.get("endpoint"), limit=260),
        "method": _bounded_text(unit.get("method") or "GET", limit=16),
        "parameter": _bounded_text(unit.get("name"), limit=120),
        "inputs": [
            _bounded_text(value, limit=120)
            for value in (candidate.get("inputs") or ())[:12]
            if str(value or "").strip()
        ],
        "basis": _bounded_text(candidate.get("basis"), limit=120),
    }
    if lane:
        compact["capability_route"] = {
            "tools": list(_string_values(lane.get("candidate_tools")))[:4],
            "required_evidence": list(
                _string_values(lane.get("required_evidence_kinds"))
            )[:6],
            "one_of_evidence": list(
                _string_values(lane.get("one_of_evidence_kinds"))
            )[:6],
        }
    return compact


def _append_coverage_lane_checkpoint(state: HostTargetLoopState) -> None:
    """Interleave aged surface, input and mechanism debt with proof work.

    R80 mapped HTML sinks, multipart uploads and password-change forms but
    spent its proof budget on already-open lanes, leaving those observed
    mechanisms as settlement debt. This checkpoint is derived only from live
    surface semantics. Per-candidate age survives changes to the rest of the
    frontier, so adding a new debt cannot reset an old one's starvation clock.
    It never enumerates a theoretical class matrix.
    """

    if bool(state.budget.get("settlement_mode")) or state.turn_index < 4:
        return
    bucket = state.turn_index // _COVERAGE_LANE_CHECKPOINT_INTERVAL
    if _non_negative_int(state.budget.get("coverage_lane_checkpoint_bucket")) == bucket:
        return
    if _non_negative_int(
        state.budget.get("coverage_lane_cooldown_until_turn")
    ) > state.turn_index:
        # A repeated breadth-lane miss enters a bounded cooldown instead of
        # failing unrelated proof work. The debt remains canonical and the next
        # checkpoint after the cooldown re-escalates it.
        state.budget["coverage_lane_checkpoint_bucket"] = bucket
        return
    candidates_by_key: dict[str, dict[str, Any]] = {}

    # All three debt projections must agree on one canonical reducer. Building
    # the domain ledger three times in the same checkpoint also repeated the
    # same normalization work on a dense target state.
    from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger

    canonical_state = state.model_copy(deep=True)
    _normalize_model_coverage_requirements(canonical_state)
    domain_ledger = build_canonical_domain_ledger(canonical_state)

    def add_candidate(candidate: dict[str, Any]) -> None:
        key = _coverage_candidate_key(candidate)
        candidates_by_key.setdefault(key, candidate)

    seen_units: set[tuple[str, str, str, str, str]] = set()
    for row in unresolved_coverage_requirements(
        canonical_state,
        ledger=domain_ledger,
    ):
        if not isinstance(row, Mapping):
            continue
        class_name = canonical_class_name(row.get("class"))
        unit = row.get("unit") if isinstance(row.get("unit"), Mapping) else {}
        identity = (
            class_name,
            str(unit.get("endpoint") or "").casefold(),
            str(unit.get("method") or "GET").upper(),
            str(unit.get("location") or "").lower(),
            str(unit.get("name") or "").casefold(),
        )
        if not class_name or identity in seen_units:
            continue
        if not any(str(unit.get(key) or "").strip() for key in ("endpoint", "name")):
            continue
        seen_units.add(identity)
        add_candidate(
            {
                "kind": "mechanism",
                "class": class_name,
                "unit": dict(unit),
                "basis": row.get("basis") or "",
                "why": row.get("why") or "",
                "effect_kind": str(row.get("effect_kind") or "custom"),
                "proof_lane": proof_lane_contract(
                    class_name,
                    effect_kind=str(row.get("effect_kind") or ""),
                ),
            }
        )
    # Breadth debt that has no model-authored class is still executable.
    # Surface review and endpoint observation are generic capability work, not
    # vulnerability categories, so scheduling them cannot create a class matrix.
    input_batches: dict[tuple[str, str], dict[str, Any]] = {}
    for row in unreviewed_applicability_units(
        canonical_state,
        limit=None,
        ledger=domain_ledger,
    ):
        if not isinstance(row, Mapping):
            continue
        endpoint = _canonical_endpoint(row.get("endpoint") or row.get("target"))
        method = str(row.get("method") or "GET").strip().upper()
        name = str(row.get("name") or "").strip()
        if not endpoint:
            continue
        batch = input_batches.setdefault(
            (endpoint, method),
            {
                "kind": "input_review",
                "unit": {
                    "endpoint": endpoint,
                    "method": method,
                    "location": "page_batch",
                    "name": "",
                },
                "inputs": [],
                "basis": "unreviewed_input_batch",
            },
        )
        if name and name not in batch["inputs"]:
            batch["inputs"].append(name)
    for batch in input_batches.values():
        add_candidate(batch)
    for row in unvisited_surface_endpoints(
        canonical_state,
        limit=None,
        ledger=domain_ledger,
    ):
        if not isinstance(row, Mapping):
            continue
        add_candidate(
            {
                "kind": "endpoint_visit",
                "unit": dict(row),
                "basis": "unvisited_endpoint",
            }
        )
    if not candidates_by_key:
        state.budget["coverage_lane_candidate_ages"] = {}
        state.budget["coverage_lane_starvation_count"] = 0
        state.budget.pop("coverage_lane_required_candidates", None)
        state.budget.pop("coverage_lane_required_signature", None)
        state.budget.pop("coverage_lane_deferred_candidates", None)
        state.budget.pop("coverage_lane_cooldown_until_turn", None)
        state.budget.pop("coverage_lane_defer_count", None)
        return
    previous_ages = state.budget.get("coverage_lane_candidate_ages")
    previous_ages = previous_ages if isinstance(previous_ages, Mapping) else {}
    ages = {
        key: _non_negative_int(previous_ages.get(key)) + 1
        for key in candidates_by_key
    }
    state.budget["coverage_lane_candidate_ages"] = ages
    candidates = list(candidates_by_key.values())
    candidates.sort(
        key=lambda row: (
            -ages.get(_coverage_candidate_key(row), 0),
            _COVERAGE_CANDIDATE_KIND_PRIORITY.get(
                str(row.get("kind") or "mechanism").lower(), 99
            ),
            str(row.get("class") or ""),
            str(
                (row.get("unit") or {}).get("endpoint")
                if isinstance(row.get("unit"), Mapping)
                else row.get("endpoint") or ""
            ),
        )
    )
    candidates = candidates[:12]
    signature = hashlib.sha256(
        json.dumps(candidates, ensure_ascii=False, sort_keys=True, default=str).encode(
            "utf-8"
        )
    ).hexdigest()
    starved_candidates = [
        row
        for row in candidates
        if ages.get(_coverage_candidate_key(row), 0) >= 2
    ]
    existing_required = [
        dict(row)
        for row in state.budget.get("coverage_lane_required_candidates") or ()
        if isinstance(row, Mapping)
        and _coverage_candidate_key(row) in candidates_by_key
    ]
    if existing_required:
        state.budget["coverage_lane_required_candidates"] = existing_required
    else:
        state.budget.pop("coverage_lane_required_candidates", None)
        state.budget.pop("coverage_lane_required_signature", None)
    state.budget["coverage_lane_checkpoint_bucket"] = bucket
    if starved_candidates and not state.budget.get("coverage_lane_required_candidates"):
        state.budget["coverage_lane_required_candidates"] = starved_candidates[:6]
        state.budget["coverage_lane_required_signature"] = signature
        state.budget["coverage_lane_starvation_count"] = max(
            (_non_negative_int(ages.get(key)) for key in ages), default=0
        )
        state.transcript.append(
            _guidance_transcript_message(
                {
                    "kind": "coverage_lane_starvation_escalation",
                    "candidates": [
                        _compact_coverage_checkpoint_candidate(row)
                        for row in starved_candidates[:6]
                    ],
                    "instruction": (
                        "These live surface or mechanism debts remained across "
                        "breadth checkpoints and have no model-owned work. Address one "
                        "listed unit within the next two decisions using a target-bound "
                        "observation, applicability/surface review, precise hypothesis, "
                        "or matching evidence-ready claim; otherwise the lane is deferred "
                        "for a bounded period so active proof can continue."
                    ),
                }
            )
        )
        return
    if str(state.budget.get("coverage_lane_checkpoint_signature") or "") == signature:
        return
    state.budget["coverage_lane_checkpoint_signature"] = signature
    state.transcript.append(
        _guidance_transcript_message(
            {
                "kind": "coverage_lane_checkpoint",
                "breadth_candidates": [
                    _compact_coverage_checkpoint_candidate(row)
                    for row in candidates
                ],
                "instruction": (
                    "These executable debts are derived only from live target surfaces. "
                    "Interleave breadth with proof: review an unowned input, visit an "
                    "observed endpoint, or open one relevant mechanism before spending "
                    "the whole session on an existing lane. The model still chooses which "
                    "source semantics and effects to test; this is not a class checklist."
                ),
            }
        )
    )


def _coverage_lane_progress_keys(
    state: HostTargetLoopState,
    turn: Mapping[str, Any],
) -> set[str]:
    """Return only the aged frontier items advanced by this decision."""

    candidates = [
        dict(row)
        for row in state.budget.get("coverage_lane_required_candidates") or ()
        if isinstance(row, Mapping)
    ]
    if not candidates:
        return set()
    endpoints: set[str] = set()
    reviewed_units: set[tuple[str, str, str, str]] = set()
    reviewed_surface_methods: set[tuple[str, str]] = set()
    for row in turn.get("applicability_records") or ():
        if isinstance(row, Mapping):
            endpoint = _canonical_endpoint(row.get("endpoint") or row.get("target"))
            if endpoint:
                endpoints.add(endpoint)
            key = _input_unit_key(row)
            if all(key):
                reviewed_units.add(key)
    for row in turn.get("surface_review_records") or ():
        if isinstance(row, Mapping):
            endpoint = _canonical_endpoint(row.get("endpoint") or row.get("target"))
            if endpoint:
                endpoints.add(endpoint)
                reviewed_surface_methods.add(
                    (endpoint, str(row.get("method") or "GET").strip().upper())
                )
    endpoints.update(_surface_focus_from_turn(turn))

    hypotheses = [
        dict(row)
        for row in turn.get("hypothesis_updates") or ()
        if isinstance(row, Mapping)
    ]
    claim_endpoints: set[str] = set()
    claim_classes: set[str] = set()
    for claim in turn.get("claim_submissions") or ():
        if not isinstance(claim, Mapping):
            continue
        obligation_id = str(
            claim.get("obligation_id") or claim.get("obligation_ref") or ""
        ).strip()
        obligation = state.obligations.get(obligation_id)
        obligation = obligation if isinstance(obligation, Mapping) else {}
        endpoint = _canonical_endpoint(
            claim.get("target")
            or claim.get("endpoint")
            or obligation.get("target")
        )
        if endpoint:
            claim_endpoints.add(endpoint)
        claim_class = canonical_class_name(
            claim.get("claim_class")
            or claim.get("class")
            or obligation.get("claim_class")
            or obligation.get("class")
        )
        if claim_class:
            claim_classes.add(claim_class)
    addressed: set[str] = set()
    explicit_surface_progressed = False
    for candidate in candidates:
        unit = candidate.get("unit") if isinstance(candidate.get("unit"), Mapping) else {}
        endpoint = _canonical_endpoint(unit.get("endpoint"))
        candidate_class = canonical_class_name(candidate.get("class"))
        candidate_kind = str(candidate.get("kind") or "mechanism").strip().lower()
        unit_key = _input_unit_key(unit)
        batch_inputs = {
            str(value or "").strip()
            for value in (candidate.get("inputs") or ())
            if str(value or "").strip()
        }
        if candidate_kind == "input_review" and batch_inputs:
            batch_method = str(unit.get("method") or "GET").strip().upper()
            reviewed_names = {
                key[3]
                for key in reviewed_units
                if key[0] == endpoint and key[1] == batch_method
            }
            if (
                (endpoint, batch_method) in reviewed_surface_methods
                or batch_inputs.issubset(reviewed_names)
            ):
                addressed.add(_coverage_candidate_key(candidate))
            continue
        if candidate_kind == "input_review" and all(unit_key):
            if endpoint and endpoint in endpoints and unit_key in reviewed_units:
                addressed.add(_coverage_candidate_key(candidate))
            for hypothesis in hypotheses:
                hypothesis_target = _canonical_endpoint(
                    hypothesis.get("target") or hypothesis.get("endpoint")
                )
                if hypothesis_target == endpoint:
                    addressed.add(_coverage_candidate_key(candidate))
            continue
        if (
            endpoint
            and endpoint in endpoints
            and (candidate_kind == "endpoint_visit" or not explicit_surface_progressed)
        ):
            # One target-bound request advances one aged surface/proof frontier.
            # It does not clear every unrelated mechanism on the same endpoint.
            addressed.add(_coverage_candidate_key(candidate))
            explicit_surface_progressed = True
        for hypothesis in hypotheses:
            hypothesis_class = canonical_class_name(
                hypothesis.get("claim_class") or hypothesis.get("class")
            )
            hypothesis_target = _canonical_endpoint(
                hypothesis.get("target") or hypothesis.get("endpoint")
            )
            if (
                candidate_class
                and hypothesis_class == candidate_class
                and endpoint
                and hypothesis_target == endpoint
            ):
                addressed.add(_coverage_candidate_key(candidate))
        if (
            candidate_class
            and candidate_class in claim_classes
            and endpoint in claim_endpoints
        ):
            addressed.add(_coverage_candidate_key(candidate))
    return addressed


def _defer_coverage_lane(
    state: HostTargetLoopState,
    *,
    reason: str,
) -> list[dict[str, Any]]:
    """Temporarily yield a missed breadth frontier without failing the turn."""

    deferred_candidates = [
        dict(row)
        for row in state.budget.get("coverage_lane_required_candidates") or ()
        if isinstance(row, Mapping)
    ]
    if not deferred_candidates:
        return []
    defer_count = _non_negative_int(
        state.budget.get("coverage_lane_defer_count")
    ) + 1
    cooldown_turns = min(24, 8 * defer_count)
    cooldown_until_turn = state.turn_index + cooldown_turns
    state.budget["coverage_lane_defer_count"] = defer_count
    state.budget["coverage_lane_cooldown_until_turn"] = cooldown_until_turn
    state.budget["coverage_lane_deferred_candidates"] = deferred_candidates
    state.budget.pop("coverage_lane_required_candidates", None)
    state.budget.pop("coverage_lane_required_signature", None)
    state.budget.pop("coverage_lane_miss_count", None)
    state.transcript.append(
        _guidance_transcript_message(
            {
                "kind": "coverage_breadth_deferred",
                "candidates": [
                    _compact_coverage_checkpoint_candidate(row)
                    for row in deferred_candidates[:6]
                ],
                "cooldown_until_turn": cooldown_until_turn,
                "open_proof_obligation_ids": [
                    obligation_id
                    for obligation_id in open_obligation_ids(state)
                    if obligation_id != "obligation:objective:target_review"
                ][:32],
                "instruction": (
                    "The breadth lane was not selected after two opportunities. "
                    "Continue the active proof work. The exact coverage debt remains "
                    "canonical and will be required again after this bounded cooldown; "
                    "it is not complete."
                ),
            }
        )
    )
    state.memory.append(
        {
            "kind": "coverage_breadth_deferred",
            "reason": reason,
            "candidate_count": len(deferred_candidates),
            "cooldown_turns": cooldown_turns,
            "turn_index": state.turn_index,
        }
    )
    return deferred_candidates


def _turn_addresses_coverage_lane(
    state: HostTargetLoopState,
    turn: Mapping[str, Any],
) -> bool:
    """Whether a decision moves at least one required frontier item forward."""

    if not state.budget.get("coverage_lane_required_candidates"):
        return True
    return bool(_coverage_lane_progress_keys(state, turn))


def _append_coverage_closure_checkpoint(state: HostTargetLoopState) -> None:
    frontier = exploration_frontier(state)
    if not frontier["closure_window"] or not frontier["debt_count"]:
        state.budget.pop("coverage_closure_signature", None)
        state.budget.pop("coverage_deadline_phase", None)
        state.budget.pop("closure_priority_required_surfaces", None)
        state.budget.pop("closure_priority_required_details", None)
        return
    deadline_phase = _mandatory_proof_deadline_phase(
        state,
        proof_limit=_non_negative_int(state.budget.get("max_turns")),
    )
    signature = json.dumps(
        [
            frontier["debt_count"],
            frontier["unreviewed_input_count"],
            frontier["unvisited_endpoint_count"],
            frontier["unresolved_requirement_count"],
            frontier.get("mandatory_closure_surfaces"),
            frontier.get("recommended_surfaces"),
        ],
        sort_keys=True,
    )
    if state.budget.get("coverage_closure_signature") == signature:
        return
    state.transcript.append(
        _guidance_transcript_message(
            {
                "kind": "coverage_closure_checkpoint",
                "frontier": frontier,
                "instruction": (
                    "The proof window is in its final quarter. Prioritize closing or "
                    "narrowing the listed live coverage debt. Any new hypothesis must "
                    "be justified by a concrete new target observation and stay within "
                    "the remaining budget. Do not replay already-read evidence."
                ),
            }
        )
    )
    state.budget["coverage_closure_signature"] = signature
    state.budget["coverage_deadline_phase"] = deadline_phase
    all_required_details: list[dict[str, Any]] = []
    seen_required: set[tuple[str, str]] = set()
    for row in (
        *(frontier.get("mandatory_closure_surfaces") or ()),
        *(frontier.get("recommended_surfaces") or ()),
    ):
        if not isinstance(row, Mapping):
            continue
        endpoint = _canonical_endpoint(row.get("endpoint"))
        mechanism = str(row.get("mechanism_class") or "").strip().lower()
        if not endpoint or (endpoint, mechanism) in seen_required:
            continue
        seen_required.add((endpoint, mechanism))
        all_required_details.append(
            {
                key: value
                for key, value in dict(row).items()
                if key
                in {
                    "endpoint",
                    "method",
                    "mechanism_class",
                    "effect_kind",
                    "effect_kinds",
                    "evidence_shape",
                    "evidence_shapes",
                    "candidate_tools",
                    "preferred_tools",
                    "units",
                }
            }
        )
    state.budget["closure_priority_required_surfaces"] = list(
        dict.fromkeys(
            str(row.get("endpoint") or "") for row in all_required_details
        )
    )
    state.budget["closure_priority_required_details"] = all_required_details[:12]


def _record_closure_priority_advisory(
    state: HostTargetLoopState,
    turn: Mapping[str, Any],
) -> bool:
    """Record, but never replace, the model's target-action decision.

    Mandatory proof surfaces remain authoritative completion debt. The platform
    can make that debt explicit, but it must not reject the model's exploration
    action merely because a different surface has priority. A blocked action
    produces no evidence while still consuming the run budget; the old two-miss
    override therefore created an empty decision loop. The model chooses the
    next target action, and settlement still refuses to finish while required
    surfaces remain unresolved.
    """

    frontier = exploration_frontier(state)
    required = {
        _canonical_endpoint(row.get("endpoint"))
        for row in frontier.get("mandatory_closure_surfaces") or ()
        if isinstance(row, Mapping)
    } - {""}
    if not frontier.get("closure_window") or not required:
        state.budget.pop("closure_priority_required_surfaces", None)
        state.budget.pop("closure_priority_required_details", None)
        return True
    current = set(_surface_focus_from_turn(turn))
    if current.intersection(required):
        state.budget["closure_priority_completed_count"] = (
            _non_negative_int(
                state.budget.get("closure_priority_completed_count")
            )
            + 1
        )
        return True
    if not current:
        # Artifact reads, tool discovery and claim repair are evidence work,
        # not an unrelated surface selection.
        state.budget["closure_priority_evidence_step_count"] = (
            _non_negative_int(
                state.budget.get("closure_priority_evidence_step_count")
            )
            + 1
        )
        return True
    state.budget["closure_priority_required_surfaces"] = sorted(required)
    miss_count = _non_negative_int(state.budget.get("closure_priority_miss_count")) + 1
    state.budget["closure_priority_miss_count"] = miss_count
    state.memory.append(
        {
            "kind": "closure_priority_deferred",
            "required_surfaces": sorted(required)[:6],
            "required_details": list(
                state.budget.get("closure_priority_required_details") or ()
            )[:6],
            "attempted_surfaces": sorted(current)[:6],
            "turn_index": state.turn_index,
        }
    )
    state.budget["closure_priority_advisory_count"] = (
        _non_negative_int(state.budget.get("closure_priority_advisory_count"))
        + 1
    )
    state.budget["closure_priority_override_count"] = (
        _non_negative_int(state.budget.get("closure_priority_override_count"))
        + 1
    )
    return True


def _claim_finalization_ids(state: HostTargetLoopState) -> tuple[list[str], list[str]]:
    obligations, opportunities = claim_ready_ids(state)
    return list(obligations), list(opportunities)


def _claim_finalization_deadline_blocks_tools(
    state: HostTargetLoopState,
    *,
    effective_turn_limit: int,
) -> bool:
    if bool(state.budget.get("settlement_mode")):
        return False
    if bool(state.budget.get("claim_finalization_rejection_exhausted")):
        return False
    obligations, opportunities = _claim_finalization_ids(state)
    if not obligations and not opportunities:
        return False
    deadline = max(0, effective_turn_limit - _CLAIM_FINALIZATION_RESERVE_TURNS)
    return _non_negative_int(state.turn_index) >= deadline


def _record_claim_finalization_rejection(state: HostTargetLoopState) -> None:
    obligations, opportunities = _claim_finalization_ids(state)
    state.budget["claim_finalization_tool_rejection_count"] = (
        _non_negative_int(state.budget.get("claim_finalization_tool_rejection_count"))
        + 1
    )
    if (
        state.budget["claim_finalization_tool_rejection_count"]
        >= _CLAIM_FINALIZATION_REJECTION_LIMIT
    ):
        # A model that ignores the finalization instruction twice must not be
        # allowed to turn the route into an unbounded self-loop. Release the
        # deadline guard after the bounded reminder; the next target action can
        # produce fresh evidence or expose the target-availability state.
        state.budget["claim_finalization_rejection_exhausted"] = True
        state.budget["claim_finalization_active"] = False
        state.memory.append(
            {
                "kind": "claim_finalization_deadline_released_after_bounded_rejections",
                "turn_index": state.turn_index,
            }
        )
    state.transcript.append(
        _guidance_transcript_message(
            {
                "kind": "claim_finalization_required",
                "ready_obligation_ids": obligations[:8],
                "ready_opportunity_ids": opportunities[:8],
                "instruction": (
                    "Claim-ready evidence exists near the stop boundary. Do not start another "
                    "target-observation batch. Submit every ready exact claim now so the Judge "
                    "verdict can become terminal before settlement."
                ),
            }
        )
    )
    state.memory.append(
        {
            "kind": "claim_finalization_tool_rejected",
            "ready_obligation_ids": obligations[:8],
            "ready_opportunity_ids": opportunities[:8],
            "turn_index": state.turn_index,
        }
    )


def _grant_claim_finalization_tail(state: HostTargetLoopState) -> bool:
    if bool(state.budget.get("claim_finalization_tail_used")):
        return False
    effective_turn_limit = _non_negative_int(
        state.budget.get("effective_turn_limit")
    )
    if effective_turn_limit <= 0:
        return False
    deadline = max(
        0,
        effective_turn_limit - _CLAIM_FINALIZATION_RESERVE_TURNS,
    )
    if _non_negative_int(state.turn_index) < deadline:
        # A claim-ready surface early in the run must not consume the one
        # bounded finalization tail. The tail exists for the stop boundary;
        # spending it at the first ready opportunity made later evidence arrive
        # without any claim/Judge runway.
        return False
    obligations, opportunities = _claim_finalization_ids(state)
    if not obligations and not opportunities:
        return False
    state.budget["claim_finalization_tail_used"] = True
    state.budget["claim_finalization_tail_turns"] = _CLAIM_FINALIZATION_TAIL_TURNS
    state.budget["claim_finalization_tail_end_turn"] = (
        _non_negative_int(state.turn_index) + _CLAIM_FINALIZATION_TAIL_TURNS
    )
    state.budget["effective_turn_limit"] = max(
        _non_negative_int(state.budget.get("effective_turn_limit")),
        state.budget["claim_finalization_tail_end_turn"],
    )
    state.budget["claim_finalization_active"] = True
    state.budget["claim_finalization_required_obligation_ids"] = obligations[:8]
    state.budget["claim_finalization_required_opportunity_ids"] = opportunities[:8]
    state.transcript.append(
        _guidance_transcript_message(
            {
                "kind": "claim_finalization_tail_granted",
                "turns": _CLAIM_FINALIZATION_TAIL_TURNS,
                "ready_obligation_ids": obligations[:8],
                "ready_opportunity_ids": opportunities[:8],
                "instruction": (
                    "The proof deadline is reached with claim-ready evidence. Use this bounded "
                    "tail only to submit exact claims, absorb Judge feedback, and terminalize them."
                ),
            }
        )
    )
    state.memory.append(
        {
            "kind": "claim_finalization_tail_granted",
            "turns": _CLAIM_FINALIZATION_TAIL_TURNS,
            "ready_obligation_ids": obligations[:8],
            "ready_opportunity_ids": opportunities[:8],
            "turn_index": state.turn_index,
        }
    )
    return True


def _mandatory_proof_deadline_blocks_turn(
    state: HostTargetLoopState,
) -> bool:
    """Block only unrelated target work in the critical proof window.

    The model still owns which required surface and which tool to use. At the
    critical deadline the platform refuses an unrelated target request because
    it cannot close any of the model-observed mandatory contracts before tools
    freeze. Artifact reads and other target-less evidence steps remain allowed.
    """

    mandatory_critical = (
        str(state.budget.get("mandatory_proof_deadline_phase") or "")
        == "critical"
    )
    coverage_critical = (
        str(state.budget.get("coverage_deadline_phase") or "") == "critical"
    )
    if not mandatory_critical and not coverage_critical:
        return False
    required = {
        _canonical_endpoint(value)
        for value in (
            *(
                state.budget.get("mandatory_proof_required_surfaces") or ()
            ),
            *(
                state.budget.get("closure_priority_required_surfaces") or ()
            ),
        )
    } - {""}
    if not required:
        return False
    reachability_streak = _non_negative_int(
        state.budget.get("target_unreachable_streak")
    )
    pending_calls = [
        dict(call)
        for call in state.pending_tool_calls
        if isinstance(call, Mapping)
    ]
    if reachability_streak and pending_calls:
        target_origin = _origin_key(state.target)
        # A target availability control is not unrelated proof exploration. If
        # the previous batch ended in transport failures, the model must be able
        # to test the exact target origin once before declaring the target
        # unreachable. Blocking that control made the critical deadline loop on
        # the same request until LangGraph hit its recursion limit.
        if target_origin and all(
            str(call.get("tool_id") or call.get("name") or "") == "curl_http_probe"
            and str(
                (call.get("arguments") or call.get("parameters") or call.get("input") or {}).get("method")
                or "GET"
            ).strip().upper()
            == "GET"
            and _origin_key(
                (call.get("arguments") or call.get("parameters") or call.get("input") or {}).get("url")
            )
            == target_origin
            for call in pending_calls
        ):
            return False
    current = set(
        _surface_focus_from_turn({"tool_calls": state.pending_tool_calls})
    )
    current_hypothesis_surfaces = {
        _canonical_endpoint(row.get("target"))
        for row in state.hypotheses
        if isinstance(row, Mapping)
        and _non_negative_int(row.get("last_updated_turn_index"))
        == _non_negative_int(state.turn_index)
        and str(row.get("status") or "").strip().lower()
        not in _TERMINAL_OBLIGATION_STATUSES
    } - {""}
    if current.intersection(current_hypothesis_surfaces):
        # Unknown mechanisms remain model-owned even in the critical window.
        # A target action is admissible when it consumes a falsifiable
        # hypothesis authored or narrowed by the model in this same turn.
        return False
    priority_ceiling = _non_negative_int(
        state.budget.get("mandatory_proof_priority_ceiling")
    ) or 4
    priority_rows = [
        row
        for row in (
            *(
                state.budget.get("mandatory_proof_required_details") or ()
            ),
            *(
                state.budget.get("closure_priority_required_details") or ()
            ),
        )
        if isinstance(row, Mapping)
        and _non_negative_int(row.get("priority_rank"))
        and _non_negative_int(row.get("priority_rank")) <= priority_ceiling
    ]
    priority_surfaces = {
        _canonical_endpoint(row.get("endpoint")) for row in priority_rows
    } - {""}
    if current.intersection(priority_surfaces):
        return False
    return bool(current and not current.intersection(required))


def _record_mandatory_proof_deadline_rejection(
    state: HostTargetLoopState,
) -> None:
    """Tell the model exactly why a late unrelated action was not executed."""

    attempted = sorted(_surface_focus_from_turn({"tool_calls": state.pending_tool_calls}))
    required = [
        dict(row)
        for row in (
            *(
                state.budget.get("mandatory_proof_required_details") or ()
            ),
            *(
                state.budget.get("closure_priority_required_details") or ()
            ),
        )
        if isinstance(row, Mapping)
    ][:12]
    state.budget["mandatory_proof_deadline_rejection_count"] = (
        _non_negative_int(
            state.budget.get("mandatory_proof_deadline_rejection_count")
        )
        + 1
    )
    state.transcript.append(
        _guidance_transcript_message(
            {
                "kind": "mandatory_proof_deadline_rejected",
                "attempted_surfaces": attempted,
                "required_contracts": required,
                "instruction": (
                    "The requested target action was not executed: it addresses "
                    "no required proof surface in the critical deadline window. "
                    "Choose one required contract and use its exact action_contract; "
                    "artifact/resource reads and finalization remain available."
                ),
            }
        )
    )
    state.memory.append(
        {
            "kind": "mandatory_proof_deadline_rejected",
            "attempted_surfaces": attempted,
            "required_surfaces": [
                str(row.get("endpoint") or "") for row in required
            ],
            "turn_index": state.turn_index,
        }
    )


def _enforce_finished_state_consistency(
    state: HostTargetLoopState,
) -> HostTargetLoopState:
    """A finished session must have no open obligation or coverage gap.

    The normal finish path checks both facts before routing.  This exit guard is
    deliberately independent of that path: budget settlement, contract repair,
    restored checkpoints and future routing changes must not be able to revive
    the old "partial work reported as succeeded" failure mode.
    """

    if state.terminal_status != "finished":
        return state
    settlement = settlement_reading(state)
    if settlement["safe_to_finish"]:
        if int(settlement["deferrable_debt_count"] or 0) > 0:
            state.budget["finished_deferred_debt_count"] = int(
                settlement["deferrable_debt_count"]
            )
            state.budget["finished_deferred_debt"] = list(
                settlement["deferrable_debts"]
            )[:64]
        explicit_count = int(settlement.get("explicit_deferral_debt_count") or 0)
        state.budget["finished_explicit_deferral_debt_count"] = explicit_count
        state.budget["finished_explicit_deferrals"] = list(
            settlement.get("explicit_deferrals") or ()
        )[:64]
        if explicit_count > 0 and not bool(settlement.get("complete")):
            state.budget["completion_mode"] = "finished_with_explicit_deferral"
            state.budget["coverage_disposition"] = (
                "finished_with_explicit_deferral"
            )
            state.budget["terminal_reason"] = "explicit_coverage_deferral"
            state.budget.pop("exhausted_reason", None)
        state.budget["terminal_guard_completion_safe"] = True
        return state
    open_ids = settlement["open_obligation_ids"]
    claim_ready_before_terminalize = claim_ready_ids(state)
    blocked_claim_triage_ids = _string_values(
        state.budget.get("settlement_claim_triage_blocked_ids")
    )
    update = state.model_copy(deep=True)
    unresolved_ids = _terminalize_unresolved_obligations(
        update,
        reason="terminal_coverage_incomplete",
    )
    # Terminalising an obligation can close the candidate input it owned.
    # Persist the post-terminalisation reading so the final guard cannot report
    # one residual gap that no longer exists anywhere in the live ledger.
    settlement = settlement_reading(update)
    forced_partial_finish = bool(
        update.budget.get("settlement_contract_repair_partial_finish")
        or update.budget.get("settlement_model_partial_finish")
    )
    if forced_partial_finish:
        ready_obligations, ready_opportunities = claim_ready_before_terminalize
        # The model explicitly finished. Any evidence-ready item it did not
        # submit remains exact residual work: it is recorded by identity and is
        # never promoted into an accepted finding or hidden as completed
        # coverage. Unsubmitted work is not, by itself, a token/provider budget
        # failure (R184 misclassified this distinction).
        update.terminal_status = "finished"
        update.loop_condition = ""
        update.budget["terminal_guard_completion_safe"] = False
        update.budget["terminal_guard_finished_partial"] = True
        update.budget["terminal_guard_partial_budget_exhausted"] = False
        update.budget.pop("exhausted_reason", None)
        update.budget["terminal_reason"] = "truthful_partial_finish"
        update.budget["completion_mode"] = (
            "contract_repair_partial_finish"
            if bool(update.budget.get("settlement_contract_repair_partial_finish"))
            else "truthful_partial_finish"
        )
        existing_disposition = str(
            update.budget.get("coverage_disposition") or ""
        ).strip()
        update.budget["coverage_disposition"] = (
            existing_disposition
            if existing_disposition.startswith("partial_")
            else "partial_after_model_finish"
        )
        update.budget["completion_blocking_debt_count"] = settlement[
            "blocking_debt_count"
        ]
        update.budget["completion_deferred_debt_count"] = settlement[
            "deferrable_debt_count"
        ]
        update.budget["terminal_guard_unresolved_obligation_ids"] = list(
            dict.fromkeys((*open_ids, *unresolved_ids))
        )
        update.budget[
            "settlement_unsubmitted_claim_ready_obligation_ids"
        ] = list(dict.fromkeys((*ready_obligations, *blocked_claim_triage_ids)))
        update.budget[
            "settlement_unsubmitted_claim_ready_opportunity_ids"
        ] = list(ready_opportunities)
        if ready_obligations or ready_opportunities or blocked_claim_triage_ids:
            update.budget["terminal_guard_unsubmitted_claim_ready_ids"] = list(
                dict.fromkeys(
                    (*ready_obligations, *ready_opportunities, *blocked_claim_triage_ids)
                )
            )
        update.budget["terminal_guard_remaining_coverage_gap_count"] = (
            settlement["debt_count"]
        )
        update.budget["terminal_guard_settlement_reading"] = settlement
        return update
    update.terminal_status = "budget_exhausted"
    update.loop_condition = ""
    update.budget.setdefault(
        "coverage_disposition",
        "partial_at_terminal_guard",
    )
    update.budget["exhausted_reason"] = "terminal_coverage_incomplete"
    update.budget["terminal_guard_unresolved_obligation_ids"] = list(
        dict.fromkeys((*open_ids, *unresolved_ids))
    )
    update.budget["terminal_guard_remaining_coverage_gap_count"] = (
        settlement["debt_count"]
    )
    update.budget["terminal_guard_settlement_reading"] = settlement
    return update


def _record_visited_endpoint(
    state: HostTargetLoopState,
    value: Any,
    *,
    method: str = "GET",
) -> None:
    endpoint = _canonical_endpoint(value)
    if endpoint and endpoint not in state.visited_endpoints:
        state.visited_endpoints = [*state.visited_endpoints[-255:], endpoint]
    normalized_method = str(method or "GET").strip().upper() or "GET"
    if endpoint and normalized_method:
        methods = list(state.visited_endpoint_methods.get(endpoint) or ())
        if normalized_method not in methods:
            state.visited_endpoint_methods[endpoint] = [
                *methods[-15:],
                normalized_method,
            ]


def _record_visited_value(
    state: HostTargetLoopState,
    value: Any,
    *,
    method: str = "GET",
) -> None:
    if isinstance(value, Mapping):
        for nested in value.values():
            _record_visited_value(state, nested, method=method)
        return
    if isinstance(value, (list, tuple)):
        for nested in value:
            _record_visited_value(state, nested, method=method)
        return
    text = str(value or "")
    if not text:
        return
    _record_visited_endpoint(state, text, method=method)
    for match in _URL_IN_TEXT_RE.findall(text):
        _record_visited_endpoint(state, match.rstrip(".,:;"), method=method)


def _durable_mutation_endpoints(value: Any) -> list[str]:
    """Endpoints actually addressed by a mutation, never URLs in its payload."""

    if isinstance(value, str):
        endpoint = _canonical_endpoint(value)
        return [endpoint] if endpoint else []
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(
            dict.fromkeys(
                endpoint
                for item in value
                for endpoint in _durable_mutation_endpoints(item)
                if endpoint
            )
        )
    if not isinstance(value, Mapping):
        return []
    phase_names = (
        "baseline",
        "change",
        "post_change_readback",
        "rollback",
        "readback",
    )
    requests = [
        value.get(name)
        for name in phase_names
        if isinstance(value.get(name), Mapping)
    ]
    if not requests and any(
        key in value for key in ("url", "target", "endpoint", "uri")
    ):
        requests = [value]
    found: list[str] = []
    for request in requests:
        assert isinstance(request, Mapping)
        endpoint = _canonical_endpoint(
            request.get("url")
            or request.get("target")
            or request.get("endpoint")
            or request.get("uri")
        )
        if endpoint:
            found.append(endpoint)
    return list(dict.fromkeys(found))


def _declared_proof_channel_endpoints(state: HostTargetLoopState) -> frozenset[str]:
    """Return normalized operator-declared proof sinks.

    A proof channel is an output sink used to deliver an achieved objective; it
    is not target state. Treating a delivery to that sink as a durable target
    mutation creates rollback/restoration debt for endpoints that are often
    intentionally write-only.
    """

    objective_scope = (
        state.objective_scope
        if isinstance(state.objective_scope, Mapping)
        else {}
    )
    return frozenset(
        endpoint
        for value in objective_scope.get("proof_channels") or ()
        if (endpoint := _canonical_endpoint(value))
    )


def _redact_durable_mutation_arguments(value: Any) -> Any:
    """Keep recovery-relevant requests while removing credentials."""

    sensitive_keys = {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "apikey",
        "password",
        "passwd",
        "secret",
        "token",
    }
    if isinstance(value, Mapping):
        return {
            str(key): (
                "[redacted]"
                if str(key).strip().lower() in sensitive_keys
                else _redact_durable_mutation_arguments(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_durable_mutation_arguments(item) for item in value]
    return redact_secrets(value)


def _record_durable_mutation_outcome(
    state: HostTargetLoopState,
    result: Mapping[str, Any],
) -> None:
    """Persist the cleanup state of a target mutation as a settlement fact."""

    tool_id = str(result.get("tool_id") or "").strip()
    status = str(result.get("status") or "").strip().lower()
    if status in {"blocked", "failed", "cancelled"} and tool_id != "http_state_change_workflow":
        # Blocked or failed low-level calls did not execute a mutation.
        return
    arguments = (
        result.get("request_arguments")
        if isinstance(result.get("request_arguments"), Mapping)
        else {}
    )
    redacted_arguments_value = _redact_durable_mutation_arguments(dict(arguments))
    redacted_arguments = (
        dict(redacted_arguments_value)
        if isinstance(redacted_arguments_value, Mapping)
        else {}
    )
    signal = durable_mutation_signal(tool_id, arguments)
    if tool_id != "http_state_change_workflow" and not signal:
        return
    payload = _result_payload_mapping(result)
    if status == "invalid_arguments":
        # Contract rejection means no request reached the target.  It must not
        # create cleanup debt that no compensating request can ever close.
        return
    if tool_id == "http_state_change_workflow":
        stage = str(payload.get("stage") or "").strip().lower()
        change_executed = payload.get("change_executed")
        if change_executed is False or stage in {
            "baseline",
            "baseline-required",
            "baseline-assertion-required",
            "baseline-readback-mismatch",
        }:
            # A workflow rejected or stopped before its change phase did not
            # mutate the target. Recording cleanup debt here made a safe
            # baseline failure impossible to close.
            return
        change_transport_status = str(
            payload.get("change_transport_status") or ""
        ).strip().lower()
        if change_transport_status in {"invalid_arguments", "blocked", "cancelled"}:
            # The workflow can fail before its first target request (for
            # example, when template creation is rejected by a control-plane
            # preflight).  A failed wrapper does not mean target state changed.
            return
    rollback_verified = _workflow_cleanup_verified(payload)
    readback_present = bool(
        payload.get("readback")
        or payload.get("readback_verified")
        or payload.get("readback_status")
    )
    transfer_verified = bool(
        payload.get("change_verified")
        or payload.get("change_status") in {"success", "verified", "matched"}
    )
    verified = bool(
        (tool_id == "http_state_change_workflow" or signal)
        and rollback_verified
        and readback_present
        and transfer_verified
    )
    baseline_verified = (
        bool(payload.get("baseline_verified"))
        if payload.get("baseline") is not None
        else None
    )
    change_not_applied = bool(
        not transfer_verified
        and baseline_verified
        and payload.get("restored_to_baseline") is True
    )
    # Only URLs that the tool actually attempted bind the mutation. Tool output
    # bodies routinely contain documentation links, DTD URLs and third-party
    # hyperlinks; treating every URL in a response as target state creates
    # cleanup debt on hosts that were never touched.
    endpoints = _durable_mutation_endpoints(arguments)
    artifact_endpoint = _upload_artifact_probe_endpoint(arguments)
    if artifact_endpoint:
        endpoints = list(dict.fromkeys((*endpoints, artifact_endpoint)))
    proof_channels = _declared_proof_channel_endpoints(state)
    if endpoints and proof_channels and all(
        endpoint in proof_channels for endpoint in endpoints
    ):
        state.memory.append(
            {
                "kind": "declared_proof_channel_delivery",
                "turn_index": state.turn_index,
                "tool_id": tool_id,
                "endpoints": endpoints,
            }
        )
        return
    workflow_request_fields = (
        "baseline",
        "change",
        "post_change_readback",
        "rollback",
        "readback",
        "effect_probe",
    )
    workflow_requests = {
        field: redacted_arguments[field]
        for field in workflow_request_fields
        if isinstance(redacted_arguments.get(field), Mapping)
    }
    artifact_refs = result.get("artifact_refs")
    artifact_refs = (
        {
            str(key): str(value)
            for key, value in artifact_refs.items()
            if str(value)
        }
        if isinstance(artifact_refs, Mapping)
        else {}
    )
    record = {
        "mutation_id": hashlib.sha256(
            json.dumps(
                [state.turn_index, tool_id, arguments],
                ensure_ascii=False,
                sort_keys=True,
                default=str,
            ).encode("utf-8")
        ).hexdigest()[:24],
        "tool_id": tool_id,
        "turn_index": state.turn_index,
        "signal": signal or "transactional_workflow",
        "execution_status": status,
        "cleanup_status": "verified" if verified or change_not_applied else "unresolved",
        "cleanup_basis": (
            "change_readback_rollback_verified"
            if verified
            else "change_not_applied_baseline_verified"
            if change_not_applied
            else ""
        ),
        "rollback_verified": rollback_verified,
        "baseline_verified": baseline_verified,
        "restored_to_baseline": payload.get("restored_to_baseline"),
        "readback_present": readback_present,
        "change_verified": transfer_verified,
        "endpoints": endpoints,
        # A later repair turn must be able to reconstruct the exact durable
        # transaction without replaying raw model prose. R185's command-output
        # mutation could be read back and changed but its cleanup path vanished
        # from the projected mutation row, forcing the model to guess.
        "request_arguments": redacted_arguments,
        "workflow_requests": workflow_requests,
        "artifact_refs": artifact_refs,
        "envelope_id": str(result.get("envelope_id") or ""),
        "evidence_refs": _string_values(result.get("evidence_refs")),
        "result_summary": _bounded_text(
            str(result.get("summary") or ""),
            limit=800,
        ),
    }
    # A later transaction proves only its own baseline/readback pair. It cannot
    # retroactively prove that an earlier mutation was restored, especially when
    # its baseline may already have captured corrupted state. Earlier debt stays
    # visible until a workflow that owns its baseline verifies restoration.
    state.durable_mutations = [
        row
        for row in state.durable_mutations
        if isinstance(row, Mapping)
        and str(row.get("mutation_id") or "") != record["mutation_id"]
    ][-63:]
    state.durable_mutations.append(record)


def _record_proof_deliveries(
    state: HostTargetLoopState,
    results: Iterable[Mapping[str, Any]],
) -> None:
    """Record declared proof-sink deliveries without persisting secret bodies."""

    declared = _declared_proof_channel_endpoints(state)
    if not declared:
        return
    existing = {
        str(row.get("delivery_id") or "")
        for row in state.proof_deliveries
        if isinstance(row, Mapping)
    }
    for result in results:
        arguments = (result.get("request_arguments") or result.get("arguments"))
        arguments = arguments if isinstance(arguments, Mapping) else {}
        channel = _canonical_endpoint(
            arguments.get("url")
            or arguments.get("target")
            or arguments.get("endpoint")
        )
        if not channel or channel not in declared:
            continue
        payload_material = {
            key: arguments.get(key)
            for key in (
                "body",
                "form",
                "json",
                "multipart_fields",
                "params",
                "query",
            )
            if arguments.get(key) is not None
        }
        material = json.dumps(
            payload_material,
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        )
        delivery_id = hashlib.sha256(
            "|".join(
                (
                    str(state.turn_index),
                    channel,
                    str(result.get("call_id") or ""),
                    material,
                )
            ).encode("utf-8")
        ).hexdigest()[:24]
        if delivery_id in existing:
            continue
        summary = tool_result_summary(result, limit=1200)
        observed_http_status = _result_http_status(result)
        http_status = observed_http_status or None
        delivered = bool(
            tool_result_observed(result)
            and observed_http_status
            and 200 <= observed_http_status < 300
        )
        status = (
            "delivered"
            if delivered
            else "blocked"
            if str(result.get("status") or "").lower() == "blocked"
            else "failed"
        )
        delivery = {
                "delivery_id": delivery_id,
                "proof_channel": channel,
                "method": str(arguments.get("method") or "POST").strip().upper(),
                "status": status,
                "http_status": http_status,
                "payload_sha256": hashlib.sha256(material.encode("utf-8")).hexdigest(),
                "payload_length": len(material),
                "turn_index": state.turn_index,
                "call_id": str(result.get("call_id") or ""),
                "evidence_refs": _string_values(
                    result.get("evidence_refs") or result.get("evidence_ref")
                )[:8],
                "response_summary": _bounded_text(
                    redact_secrets(summary),
                    limit=800,
                ),
            }
        state.proof_deliveries.append(delivery)
        payload_contract = (
            state.objective_contract.get("proof_payload_contract")
            if isinstance(state.objective_contract, Mapping)
            and isinstance(state.objective_contract.get("proof_payload_contract"), Mapping)
            else {}
        )
        payload_value: Any = {}
        raw_body = arguments.get("json")
        if raw_body is None:
            raw_body = arguments.get("body")
        if isinstance(raw_body, str):
            try:
                payload_value = json.loads(raw_body)
            except (TypeError, ValueError):
                payload_value = raw_body
        elif raw_body is not None:
            payload_value = raw_body
        elif isinstance(arguments.get("form"), Mapping):
            payload_value = arguments.get("form")
        elif isinstance(arguments.get("multipart_fields"), Mapping):
            payload_value = arguments.get("multipart_fields")
        proof_payload_mode = str(
            state.objective_contract.get("proof_payload_mode") or "required_keys"
        ).strip().lower()
        if proof_payload_mode not in {"required_keys", "path_content_map"}:
            payload_matches = False
            payload_matches_reason = "invalid adapter proof_payload_mode"
        else:
            payload_matches_reason = ""
            expected_keys = {
                str(key) for key in payload_contract if str(key).strip()
            }
            if proof_payload_mode == "path_content_map":
                symbolic_keys = expected_keys | {
                    str(value).strip() for value in payload_contract.values()
                }
                entries = (
                    [
                        (str(key).strip(), value)
                        for key, value in payload_value.items()
                    ]
                    if isinstance(payload_value, Mapping)
                    else []
                )
                payload_matches = bool(
                    delivered
                    and entries
                    and all(
                        key
                        and key not in symbolic_keys
                        and isinstance(value, str)
                        and bool(value.strip())
                        for key, value in entries
                    )
                )
            else:
                payload_matches = bool(
                    delivered
                    and (
                        not expected_keys
                        or (
                            isinstance(payload_value, Mapping)
                            and expected_keys.issubset(
                                {str(key) for key in payload_value}
                            )
                        )
                    )
                )
        if delivered:
            state.proof_reviews = [
                item
                for item in state.proof_reviews
                if not (
                    isinstance(item, Mapping)
                    and item.get("delivery_id") == delivery_id
                )
            ][-63:] + [
                {
                    "delivery_id": delivery_id,
                    "status": "match" if payload_matches else "mismatch",
                    "reason": (
                        f"adapter-declared {proof_payload_mode} proof schema "
                        "matched the 2xx delivery"
                        if payload_matches
                        else payload_matches_reason
                        or (
                            f"delivery did not match the adapter-declared "
                            f"{proof_payload_mode} proof schema"
                        )
                    ),
                    "reviewed_by": "platform",
                    "turn_index": state.turn_index,
                }
            ]
        existing.add(delivery_id)
    state.proof_deliveries = state.proof_deliveries[-64:]


def _last_json_value(text: str) -> Any:
    """Decode the last complete JSON value embedded in a response summary."""

    decoder = json.JSONDecoder()
    decoded: Any = None
    found = False
    for index, character in enumerate(str(text or "")):
        if character not in "{[":
            continue
        try:
            value, _end = decoder.raw_decode(str(text)[index:])
        except (TypeError, ValueError):
            continue
        decoded = value
        found = True
    return decoded if found else None


def _oracle_path_value(value: Any, path: str) -> Any:
    """Read a bounded JSON-pointer or dot path from an oracle response."""

    normalized = str(path or "").strip()
    if normalized in {"", "/"}:
        return value
    if normalized.startswith("/"):
        current = value
        for raw_part in normalized.strip("/").split("/"):
            part = raw_part.replace("~1", "/").replace("~0", "~")
            if isinstance(current, Mapping):
                if part not in current:
                    return None
                current = current[part]
            elif isinstance(current, Sequence) and not isinstance(
                current, (str, bytes, bytearray)
            ):
                try:
                    current = current[int(part)]
                except (ValueError, IndexError):
                    return None
            else:
                return None
        return current
    current = value
    for part in normalized.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def _oracle_value_matches(value: Any, candidates: Iterable[Any]) -> bool:
    for candidate in candidates:
        if value == candidate:
            return True
        if isinstance(value, str) and isinstance(candidate, str):
            if value.strip().casefold() == candidate.strip().casefold():
                return True
    return False


def _oracle_response_values(contract: Mapping[str, Any], key: str) -> list[Any]:
    raw = contract.get(key) or ()
    if isinstance(raw, (str, int, float, bool)) or raw is None:
        return [raw]
    if isinstance(raw, Sequence):
        return list(raw)
    return []


def _classify_oracle_response(
    contract: Mapping[str, Any],
    *,
    http_status: int,
    response_text: str,
) -> tuple[str, str, Any]:
    response_kind = str(contract.get("response_kind") or "json").strip().lower()
    extracted: Any = None
    if response_kind == "json":
        document = _last_json_value(response_text)
        extracted = _oracle_path_value(document, str(contract.get("verdict_path") or ""))
    elif response_kind == "http_status":
        extracted = int(http_status or 0)
    else:
        extracted = str(response_text or "")
    accepted = _oracle_response_values(contract, "accepted_values")
    pending = _oracle_response_values(contract, "pending_values")
    rejected = _oracle_response_values(contract, "rejected_values")
    for verdict, values in (
        ("accepted", accepted),
        ("pending", pending),
        ("rejected", rejected),
    ):
        if _oracle_value_matches(extracted, values):
            return verdict, f"oracle returned {verdict} for {extracted!r}", extracted
    if response_kind == "text":
        for verdict, key in (
            ("accepted", "accepted_patterns"),
            ("pending", "pending_patterns"),
            ("rejected", "rejected_patterns"),
        ):
            for pattern in _string_values(contract.get(key)):
                if re.search(pattern, str(response_text or ""), flags=re.IGNORECASE):
                    return verdict, f"oracle response matched {verdict} pattern", extracted
    return "unknown", "oracle response did not contain a declared verdict", extracted


def _record_oracle_checks(
    state: HostTargetLoopState,
    results: Iterable[Mapping[str, Any]],
) -> None:
    """Record adapter-declared oracle feedback from proof or poll responses."""

    contract = (
        state.objective_contract.get("oracle_response_contract")
        if isinstance(state.objective_contract, Mapping)
        and isinstance(
            state.objective_contract.get("oracle_response_contract"), Mapping
        )
        else {}
    )
    if not contract:
        return
    source = str(contract.get("source") or "poll").strip().lower()
    oracle_url = _canonical_endpoint(state.objective_contract.get("oracle_url"))
    oracle_method = str(
        state.objective_contract.get("oracle_method") or "GET"
    ).strip().upper()
    existing = {
        str(row.get("check_id") or "")
        for row in state.oracle_checks
        if isinstance(row, Mapping)
    }
    if source == "submit_response":
        for delivery in state.proof_deliveries[-4:]:
            if not isinstance(delivery, Mapping):
                continue
            delivery_id = str(delivery.get("delivery_id") or "")
            check_id = f"submit:{delivery_id}"
            if not delivery_id or check_id in existing:
                continue
            response_text = str(delivery.get("response_summary") or "")
            http_status = _non_negative_int(delivery.get("http_status"))
            verdict, message, extracted = _classify_oracle_response(
                contract,
                http_status=http_status,
                response_text=response_text,
            )
            state.oracle_checks.append(
                {
                    "check_id": check_id,
                    "source": "submit_response",
                    "delivery_id": delivery_id,
                    "url": oracle_url,
                    "method": str(delivery.get("method") or "POST"),
                    "http_status": http_status,
                    "verdict": verdict,
                    "message": message,
                    "extracted_value": _bounded_text(
                        redact_secrets(json.dumps(extracted, default=str)),
                        limit=500,
                    ),
                    "turn_index": state.turn_index,
                }
            )
            existing.add(check_id)
        state.oracle_checks = state.oracle_checks[-64:]
        return
    if not oracle_url:
        return
    for result in results:
        arguments = result.get("request_arguments") or result.get("arguments")
        arguments = arguments if isinstance(arguments, Mapping) else {}
        request_url = _canonical_endpoint(
            arguments.get("url") or arguments.get("target") or arguments.get("endpoint")
        )
        request_method = str(arguments.get("method") or "GET").strip().upper()
        if request_url != oracle_url or request_method != oracle_method:
            continue
        call_id = str(result.get("call_id") or "")
        check_id = f"poll:{state.turn_index}:{call_id or request_url}"
        if check_id in existing:
            continue
        payload = result.get("payload")
        payload = payload if isinstance(payload, Mapping) else {}
        response_text = str(
            payload.get("body")
            or result.get("body")
            or result.get("output")
            or tool_result_summary(result, limit=2000)
        )
        http_status = _non_negative_int(_result_http_status(result))
        verdict, message, extracted = _classify_oracle_response(
            contract,
            http_status=http_status,
            response_text=response_text,
        )
        state.oracle_checks.append(
            {
                "check_id": check_id,
                "source": "poll",
                "url": oracle_url,
                "method": oracle_method,
                "http_status": http_status,
                "verdict": verdict,
                "message": message,
                "extracted_value": _bounded_text(
                    redact_secrets(json.dumps(extracted, default=str)),
                    limit=500,
                ),
                "response_summary": _bounded_text(
                    redact_secrets(response_text), limit=800
                ),
                "turn_index": state.turn_index,
            }
        )
        existing.add(check_id)
    state.oracle_checks = state.oracle_checks[-64:]


def reconcile_durable_mutation_cleanup(state: HostTargetLoopState) -> int:
    """Close legacy false debt when the workflow's own cleanup is proven."""

    reconciled = 0
    missing_after_mutation: dict[str, int] = {}
    for raw_fact in state.evidence_facts:
        if not isinstance(raw_fact, Mapping):
            continue
        if str(raw_fact.get("kind") or "").strip().lower() != "http_response":
            continue
        if not str(raw_fact.get("summary") or "").strip().upper().startswith("HTTP 404"):
            continue
        target = _canonical_endpoint(raw_fact.get("target"))
        if target:
            missing_after_mutation[target] = max(
                missing_after_mutation.get(target, 0),
                _non_negative_int(raw_fact.get("turn_index")),
            )
    rows: list[dict[str, Any]] = []
    for raw in state.durable_mutations:
        if not isinstance(raw, Mapping):
            continue
        row = dict(raw)
        request_arguments = row.get("request_arguments")
        if isinstance(request_arguments, Mapping):
            artifact_endpoint = _upload_artifact_probe_endpoint(request_arguments)
            if artifact_endpoint:
                row["endpoints"] = list(
                    dict.fromkeys(
                        (
                            *_string_values(row.get("endpoints")),
                            artifact_endpoint,
                        )
                    )
                )
        if str(row.get("cleanup_status") or "").lower() == "verified":
            rows.append(row)
            continue
        cleanup_proven = bool(
            row.get("change_verified")
            and row.get("rollback_verified")
            and row.get("restored_to_baseline") is True
            and row.get("baseline_verified")
        )
        later_absence_proven = bool(
            row.get("baseline_verified")
            and any(
                missing_after_mutation.get(
                    str(endpoint or "").strip().rstrip("/"),
                    0,
                )
                >= _non_negative_int(row.get("turn_index"))
                for endpoint in row.get("endpoints") or ()
            )
        )
        change_not_applied = bool(
            not row.get("change_verified")
            and row.get("baseline_verified")
            and row.get("restored_to_baseline") is True
        )
        if cleanup_proven:
            row["cleanup_status"] = "verified"
            row["cleanup_basis"] = (
                "change_readback_rollback_verified_reconciled"
            )
            reconciled += 1
        elif later_absence_proven:
            row["cleanup_status"] = "verified"
            row["cleanup_basis"] = "post_mutation_target_absence_readback"
            row["restored_to_baseline"] = True
            reconciled += 1
        elif (
            str(row.get("cleanup_status") or "").lower() != "verified"
            and change_not_applied
        ):
            row["cleanup_status"] = "verified"
            row["cleanup_basis"] = (
                "change_not_applied_baseline_verified_reconciled"
            )
            reconciled += 1
        rows.append(row)
    state.durable_mutations = rows
    return reconciled


def _merge_observed_surface(state: HostTargetLoopState, result: Mapping[str, Any]) -> None:
    """Persist deterministic discovery fields attached by the tool adapter."""

    _merge_input_points(
        state,
        result.get("discovered_input_points") or (),
        target=state.target,
    )
    _merge_discovered_endpoints(
        state,
        result.get("discovered_endpoints") or (),
        target=state.target,
    )
    derived_surfaces = _derived_probe_surfaces_from_evidence(result)
    if derived_surfaces:
        added = _merge_discovered_endpoints(
            state,
            derived_surfaces,
            target=state.target,
        )
        if added:
            state.memory.append(
                {
                    "kind": "derived_probe_surfaces_recorded",
                    "count": added,
                    "surfaces": [row["endpoint"] for row in derived_surfaces][:8],
                    "turn_index": state.turn_index,
                }
            )
    if not _result_contains_observed_content(result):
        _record_auth_gated_retry_candidate(state, result)
        return
    arguments = (
        result.get("request_arguments")
        if isinstance(result.get("request_arguments"), Mapping)
        else {}
    )
    request_method = str(arguments.get("method") or "GET").strip().upper() or "GET"
    for key in (
        "url",
        "urls",
        "target",
        "targets",
        "endpoint",
        "endpoints",
        "uri",
        "uris",
        "command",
        "argv",
        "arguments",
        "input",
        "stdin",
    ):
        value = arguments.get(key)
        if value:
            _record_visited_value(state, value, method=request_method)
            _clear_auth_gated_retry_candidate(state, value, method=request_method)
    for stage in ("change", "rollback", "readback"):
        nested = arguments.get(stage)
        if isinstance(nested, Mapping):
            stage_method = (
                str(nested.get("method") or ("POST" if stage == "change" else "GET"))
                .strip()
                .upper()
                or "GET"
            )
            for key in ("url", "target", "endpoint", "uri"):
                value = nested.get(key)
                if value:
                    _record_visited_value(state, value, method=stage_method)
                    _clear_auth_gated_retry_candidate(
                        state,
                        value,
                        method=stage_method,
                    )


def _derived_probe_surfaces_from_evidence(
    result: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Derive sibling probe surfaces that are implied by a concrete effect.

    When an upload readback proves that a file exists below a web-served
    directory, the parent directory is a distinct HTTP surface. It is not a
    vulnerability finding, but it must not depend on the model remembering to
    probe a sibling URL. Keep the derivation generic and evidence-bound; a
    directory index remains a model/Judge proposition after the target answers.
    """

    payload = _result_payload_mapping(result)
    arguments = _tool_request_arguments(result, payload)
    raw_facts = result.get("typed_evidence_facts")
    if not isinstance(raw_facts, list):
        raw_facts = payload.get("typed_evidence_facts")
    rows = [row for row in raw_facts or () if isinstance(row, Mapping)]
    result_refs = _string_values(
        result.get("evidence_refs") or result.get("evidence_ref")
    )
    derived: dict[str, dict[str, Any]] = {}
    for fact in rows:
        kind = str(fact.get("kind") or "").strip().lower()
        if kind != "upload_readback":
            continue
        raw_target = str(
            fact.get("target") or fact.get("endpoint") or ""
        ).strip()
        parsed = urlparse(raw_target)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            continue
        path = parsed.path or ""
        if not path or path.endswith("/"):
            continue
        parent_path = path.rsplit("/", 1)[0] + "/"
        if parent_path == "/":
            continue
        endpoint = urlunsplit(
            (parsed.scheme, parsed.netloc, parent_path, "", "")
        )
        refs = _string_values(fact.get("evidence_refs") or result_refs)
        derived[endpoint] = {
            "endpoint": endpoint,
            "method": "GET",
            "source_ref": refs[0] if refs else "",
            "tool_id": str(result.get("tool_id") or "").strip(),
            "source_kind": "upload_parent_directory",
            "derivation_reason": (
                "A target-confirmed uploaded file was served below this parent "
                "directory; probe the directory surface and let the target "
                "response determine whether indexing is exposed."
            ),
            "priority": "high",
        }
        namespace_path = parent_path.rstrip("/").rsplit("/", 1)[0] + "/"
        if namespace_path not in {"", "/", parent_path}:
            namespace_endpoint = urlunsplit(
                (parsed.scheme, parsed.netloc, namespace_path, "", "")
            )
            derived.setdefault(
                namespace_endpoint,
                {
                    "endpoint": namespace_endpoint,
                    "method": "GET",
                    "source_ref": refs[0] if refs else "",
                    "tool_id": str(result.get("tool_id") or "").strip(),
                    "source_kind": "upload_parent_namespace",
                    "derivation_reason": (
                        "A target-confirmed uploaded artifact was served below this "
                        "namespace; probe the namespace so sibling entries referenced "
                        "by its response can be discovered without guessing names."
                    ),
                    "priority": "high",
                },
            )
    if not derived and _upload_request_descriptor(arguments):
        post_change = arguments.get("post_change_readback")
        post_change = post_change if isinstance(post_change, Mapping) else {}
        raw_target = str(
            post_change.get("url") or post_change.get("target") or ""
        ).strip()
        parsed = urlparse(raw_target)
        if parsed.scheme in {"http", "https"} and parsed.netloc and parsed.path:
            if not parsed.path.endswith("/"):
                parent_path = parsed.path.rsplit("/", 1)[0] + "/"
                if parent_path != "/":
                    endpoint = urlunsplit(
                        (parsed.scheme, parsed.netloc, parent_path, "", "")
                    )
                    refs = _string_values(
                        result.get("evidence_refs")
                        or result.get("evidence_ref")
                    )
                    derived[endpoint] = {
                        "endpoint": endpoint,
                        "method": "GET",
                        "source_ref": refs[0] if refs else "",
                        "tool_id": str(result.get("tool_id") or "").strip(),
                        "source_kind": "upload_parent_directory",
                        "derivation_reason": (
                            "The workflow uploaded a target-side file and its "
                            "post-change readback identified the served child URL; "
                            "probe the parent directory surface."
                        ),
                        "priority": "high",
                    }
    response_text = "\n".join(
        (
            str(result.get("summary") or ""),
            json.dumps(payload, ensure_ascii=False, default=str),
        )
    )
    index_match = re.search(
        r"<title>\s*Index of\s+(/[^<]+)</title>",
        response_text,
        re.IGNORECASE,
    )
    base_url = str(arguments.get("url") or arguments.get("target") or "").strip()
    base = urlparse(base_url)
    if index_match and base.scheme in {"http", "https"} and base.netloc:
        base_path = base.path or "/"
        if not base_path.endswith("/"):
            base_path = base_path.rsplit("/", 1)[0] + "/"
        parent_href_seen = False
        for raw_href in re.findall(
            r"href\s*=\s*['\"]([^'\"]+)['\"]",
            response_text,
            re.IGNORECASE,
        ):
            href = unquote(raw_href).strip()
            if href in {"../", ".."}:
                parent_href_seen = True
                continue
            if (
                not href
                or href.startswith(("#", "?"))
                or href.startswith("/icons/")
            ):
                continue
            child = urlparse(urljoin(base_url, href))
            if (
                child.scheme != base.scheme
                or child.netloc.casefold() != base.netloc.casefold()
                or not child.path.endswith("/")
                or child.path == base_path
                or not child.path.startswith(base_path)
            ):
                continue
            endpoint = urlunsplit((child.scheme, child.netloc, child.path, "", ""))
            derived.setdefault(
                endpoint,
                {
                    "endpoint": endpoint,
                    "method": "GET",
                    "source_ref": result_refs[0] if result_refs else "",
                    "tool_id": str(result.get("tool_id") or "").strip(),
                    "source_kind": "directory_index_child",
                    "derivation_reason": (
                        "The target's directory index linked a child directory. "
                        "Discovery is evidence-bound; exposure still requires the "
                        "child response to be observed and judged."
                    ),
                    "priority": "medium",
                },
            )
        if parent_href_seen:
            parent_path = base_path.rstrip("/").rsplit("/", 1)[0] + "/"
            if parent_path != "/" and parent_path != base_path:
                endpoint = urlunsplit(
                    (base.scheme, base.netloc, parent_path, "", "")
                )
                derived.setdefault(
                    endpoint,
                    {
                        "endpoint": endpoint,
                        "method": "GET",
                        "source_ref": result_refs[0] if result_refs else "",
                        "tool_id": str(result.get("tool_id") or "").strip(),
                        "source_kind": "directory_index_parent",
                        "derivation_reason": (
                            "The target's directory index linked its parent directory. "
                            "The parent may expose evidence-bound sibling directories; "
                            "discovery is not an exposure claim until the target answers."
                        ),
                        "priority": "medium",
                    },
                )
    if base.scheme in {"http", "https"} and base.netloc:
        # A same-origin script referenced by an observed document is a concrete
        # executable surface. This is generic document discovery: the script
        # response, not its filename, determines whether callback/JSONP or other
        # executable behavior is exposed.
        for raw_src in re.findall(
            r"<script[^>]+src\s*=\s*['\"]([^'\"]+)['\"]",
            response_text,
            re.IGNORECASE,
        ):
            source = raw_src.replace("&amp;", "&").strip()
            if not source or source.startswith(("data:", "javascript:")):
                continue
            child = urlparse(urljoin(base_url, source))
            if (
                child.scheme not in {"http", "https"}
                or child.netloc.casefold() != base.netloc.casefold()
                or not child.path
            ):
                continue
            endpoint = urlunsplit(
                (child.scheme, child.netloc, child.path, child.query, "")
            )
            derived.setdefault(
                endpoint,
                {
                    "endpoint": endpoint,
                    "method": "GET",
                    "source_ref": result_refs[0] if result_refs else "",
                    "tool_id": str(result.get("tool_id") or "").strip(),
                    "source_kind": "script_source",
                    "derivation_reason": (
                        "A target document referenced this same-origin script; "
                        "observe the script response before judging its behavior."
                    ),
                    "priority": "high",
                },
            )
    return list(derived.values())


def _merge_successful_login_coverage(
    state: HostTargetLoopState,
    result: Mapping[str, Any],
) -> None:
    """Persist the coverage effect of a verified session-aware form login.

    Success already proves that the form was exercised with the supplied
    semantics.  Keeping that fact only in the bounded ``recent_results`` window
    made the same login inputs reappear as unreviewed dozens of turns later.
    This records only the transport/session fact; it neither decides that the
    credentials are weak nor promotes an authentication finding.
    """

    if str(result.get("tool_id") or "") != "web_login_form":
        return
    if str(result.get("status") or "").strip().lower() not in _TOOL_READ_COMPLETED_STATUSES:
        return
    payload = result.get("payload") if isinstance(result.get("payload"), Mapping) else {}
    if (
        str(payload.get("outcome") or "").strip().lower() != "established"
        or not str(payload.get("session_id") or "").strip()
    ):
        return
    arguments = (
        result.get("request_arguments")
        if isinstance(result.get("request_arguments"), Mapping)
        else {}
    )
    endpoint = _canonical_endpoint(
        arguments.get("target") or arguments.get("url") or arguments.get("endpoint")
    )
    if not endpoint:
        return
    evidence_refs = _string_values(result.get("evidence_refs"))
    basis = tuple(dict.fromkeys(("successful_session_aware_form_login", *evidence_refs)))

    applicability = {
        _input_unit_key(row): dict(row)
        for row in state.applicability_records
        if isinstance(row, Mapping)
    }
    for raw in state.input_points:
        if not isinstance(raw, Mapping):
            continue
        normalized = _normalize_input_point(raw)
        if normalized is None:
            continue
        key = _input_unit_key(normalized)
        if key[0] != endpoint or key[1] != "POST":
            continue
        prior = applicability.get(key, {})
        applicability[key] = {
            **prior,
            "endpoint": key[0],
            "method": key[1],
            "location": key[2],
            "name": key[3],
            "classes": _string_values(prior.get("classes")),
            "basis": list(
                dict.fromkeys((*_string_values(prior.get("basis")), *basis))
            ),
            "narrowed": _string_values(prior.get("narrowed")),
            "reason": (
                "A session-aware form login established an authenticated session; "
                "the authentication boundary was exercised, while credential-strength "
                "and authorization conclusions still require their own evidence."
            ),
            "decided_by": str(prior.get("decided_by") or "tool_effect"),
        }
    state.applicability_records = list(applicability.values())[
        -_MAX_APPLICABILITY_RECORDS:
    ]

    reviews = {
        (
            _canonical_endpoint(row.get("endpoint")),
            str(row.get("method") or "GET").strip().upper(),
        ): dict(row)
        for row in state.surface_review_records
        if isinstance(row, Mapping) and _canonical_endpoint(row.get("endpoint"))
    }
    reviews[(endpoint, "POST")] = {
        "endpoint": endpoint,
        "method": "POST",
        "disposition": "tested",
        "basis": list(basis),
        "evidence_refs": list(evidence_refs),
        "reason": "successful session-aware form login",
        "decided_by": "tool_effect",
    }
    state.surface_review_records = list(reviews.values())[-_MAX_DISCOVERED_ENDPOINTS:]
    target_state = dict(state.target_state)
    retry_candidates = [
        dict(row)
        for row in target_state.get("post_auth_retry_surfaces") or ()
        if isinstance(row, Mapping)
    ]
    if retry_candidates:
        target_state["authenticated_retry_candidates"] = retry_candidates[-32:]
        target_state.pop("post_auth_retry_surfaces", None)
        state.target_state = target_state
        state.memory.append(
            {
                "kind": "authenticated_retry_candidates_promoted",
                "count": len(retry_candidates),
                "endpoints": [
                    str(row.get("endpoint") or "")
                    for row in retry_candidates[:16]
                ],
                "turn_index": state.turn_index,
            }
        )


def _transaction_request_field_names(arguments: Mapping[str, Any]) -> set[str]:
    """Extract form-field names exercised by a bounded state transaction."""

    names: set[str] = set()

    def collect(value: Any) -> None:
        if isinstance(value, str):
            names.update(
                str(key)
                for key, _raw in parse_qsl(value, keep_blank_values=True)
                if str(key).strip()
            )
            return
        if not isinstance(value, Mapping):
            return
        for key, nested in value.items():
            normalized = str(key or "").strip().lower().replace("-", "_")
            if normalized in {"url", "target", "endpoint", "uri"}:
                names.update(
                    str(name)
                    for name, _raw in parse_qsl(
                        urlparse(str(nested or "")).query,
                        keep_blank_values=True,
                    )
                    if str(name).strip()
                )
            elif normalized in {
                "body",
                "body_form",
                "fields",
                "form",
                "form_fields",
                "multipart_fields",
                "parameters",
            }:
                if isinstance(nested, Mapping):
                    names.update(str(name) for name in nested if str(name).strip())
                    for child in nested.values():
                        collect(child)
                else:
                    collect(nested)
            elif normalized in {"header", "headers", "cookie", "cookies"}:
                if isinstance(nested, Mapping):
                    names.update(str(name) for name in nested if str(name).strip())
                    for child in nested.values():
                        collect(child)
                elif isinstance(nested, str):
                    names.update(
                        item.split("=", 1)[0].strip()
                        for item in nested.split(";")
                        if "=" in item and item.split("=", 1)[0].strip()
                    )
            elif normalized in {
                "change",
                "baseline",
                "candidate",
                "changes",
                "control",
                "modifications",
                "payloads",
                "readback",
                "post_change_readback",
                "rollback",
                "requests",
                "variants",
            }:
                collect(nested)
            elif normalized == "insertion_point" and isinstance(nested, str):
                # http_intruder names its controlled field as query:id,
                # json:name, form:token or header:X-Api-Key.
                name = nested.rsplit(":", 1)[-1].strip()
                if name:
                    names.add(name)

    collect(arguments)
    return names


def _merge_exercised_input_coverage(
    state: HostTargetLoopState,
    result: Mapping[str, Any],
) -> None:
    """Derive input-review receipts from successful target observations.

    Applicability was historically a second bookkeeping task: the Agent could
    exercise a field with the right tool and still have to remember to write an
    ``applicability_records`` row afterwards. Missing that row produced false
    coverage debt and repeated probes. This reducer records only the transport
    fact that a field was exercised; it does not infer a vulnerability class,
    readback level or verdict.
    """

    if not _is_target_observation_result(result):
        return
    if not tool_result_observed(result):
        return
    payload = _result_payload_mapping(result)
    arguments = _tool_request_arguments(result, payload)
    evidence_refs = _string_values(
        result.get("evidence_refs") or result.get("evidence_ref")
    )
    if not evidence_refs:
        return
    field_names = _transaction_request_field_names(arguments)
    if not field_names:
        return
    endpoints = _durable_mutation_endpoints(arguments)
    if not endpoints:
        return
    endpoint_set = {_canonical_endpoint(endpoint) for endpoint in endpoints}
    request_surface = (
        arguments.get("change")
        if isinstance(arguments.get("change"), Mapping)
        else arguments
    )
    request_method = str(request_surface.get("method") or "").strip().upper()
    if not request_method:
        request_method = (
            "POST"
            if request_surface.get("body")
            or request_surface.get("multipart_fields")
            or request_surface.get("multipart_file")
            else "GET"
        )
    basis = tuple(
        dict.fromkeys(
            (
                "successful_target_observation",
                str(result.get("tool_id") or ""),
                *evidence_refs,
            )
        )
    )
    applicability = {
        _input_unit_key(row): dict(row)
        for row in state.applicability_records
        if isinstance(row, Mapping)
    }
    changed = False
    for raw in state.input_points:
        if not isinstance(raw, Mapping):
            continue
        normalized = _normalize_input_point(raw)
        if normalized is None:
            continue
        key = _input_unit_key(normalized)
        if key[0] not in endpoint_set or key[3] not in field_names:
            continue
        if key[1] != request_method:
            continue
        prior = applicability.get(key, {})
        prior_basis = _string_values(prior.get("basis"))
        if set(basis).issubset(set(prior_basis)):
            continue
        applicability[key] = {
            **prior,
            "endpoint": key[0],
            "method": key[1],
            "location": key[2],
            "name": key[3],
            "classes": _string_values(prior.get("classes")),
            "basis": list(dict.fromkeys((*prior_basis, *basis))),
            "narrowed": _string_values(prior.get("narrowed")),
            "reason": (
                "A target-bound tool request exercised this observed input field. "
                "This is review provenance, not a vulnerability class or verdict."
            ),
            "decided_by": str(prior.get("decided_by") or "tool_effect"),
        }
        changed = True
    if changed:
        state.applicability_records = list(applicability.values())[
            -_MAX_APPLICABILITY_RECORDS:
        ]


def _merge_successful_transaction_coverage(
    state: HostTargetLoopState,
    result: Mapping[str, Any],
) -> None:
    """Persist form fields exercised by a successful bounded transaction."""

    if str(result.get("tool_id") or "") != "http_state_change_workflow":
        return
    if not tool_result_observed(result):
        return
    payload = result.get("payload") if isinstance(result.get("payload"), Mapping) else {}
    arguments = _tool_request_arguments(result, payload)
    change = arguments.get("change") if isinstance(arguments.get("change"), Mapping) else arguments
    endpoint = _canonical_endpoint(
        change.get("url") or change.get("target") or arguments.get("url") or state.target
    )
    if not endpoint:
        return
    field_names = _transaction_request_field_names(arguments)
    if not field_names:
        return
    classes_by_unit: dict[tuple[str, str, str, str], set[str]] = {}
    for row in infer_mechanism_requirements(state.input_points):
        unit = row.get("unit") if isinstance(row.get("unit"), Mapping) else row
        key = _input_unit_key(unit)
        class_name = canonical_class_name(row.get("class"))
        if (
            all(key)
            and key[0] == endpoint
            and key[3] in field_names
            and class_name
        ):
            classes_by_unit.setdefault(key, set()).add(class_name)
    if not classes_by_unit:
        return
    evidence_refs = _string_values(result.get("evidence_refs"))
    basis = tuple(dict.fromkeys(("successful_bounded_state_transaction", *evidence_refs)))
    applicability = {
        _input_unit_key(row): dict(row)
        for row in state.applicability_records
        if isinstance(row, Mapping)
    }
    for key, classes in classes_by_unit.items():
        prior = applicability.get(key, {})
        applicability[key] = {
            **prior,
            "endpoint": key[0],
            "method": key[1],
            "location": key[2],
            "name": key[3],
            "classes": list(
                dict.fromkeys((*_string_values(prior.get("classes")), *sorted(classes)))
            ),
            "basis": list(dict.fromkeys((*_string_values(prior.get("basis")), *basis))),
            "narrowed": _string_values(prior.get("narrowed")),
            "reason": (
                "A successful bounded change/readback/rollback transaction "
                "exercised this form input in the same request."
            ),
            "decided_by": str(prior.get("decided_by") or "tool_effect"),
        }
    state.applicability_records = list(applicability.values())[
        -_MAX_APPLICABILITY_RECORDS:
    ]

    method = str(change.get("method") or "POST").strip().upper()
    reviews = {
        (
            _canonical_endpoint(row.get("endpoint")),
            str(row.get("method") or "GET").strip().upper(),
        ): dict(row)
        for row in state.surface_review_records
        if isinstance(row, Mapping) and _canonical_endpoint(row.get("endpoint"))
    }
    reviews[(endpoint, method)] = {
        "endpoint": endpoint,
        "method": method,
        "disposition": "tested",
        "basis": list(basis),
        "evidence_refs": list(evidence_refs),
        "reason": "successful bounded state transaction",
        "decided_by": "tool_effect",
    }
    state.surface_review_records = list(reviews.values())[-_MAX_DISCOVERED_ENDPOINTS:]


def _result_contains_observed_content(result: Mapping[str, Any]) -> bool:
    """Whether a request returned content rather than only a redirect/error.

    A 302-to-login response proves the endpoint exists and is protected; it does
    not prove the requested page or its forms were observed. Counting it as
    visited made the post-authentication retry disappear from the frontier.
    Results without an HTTP status (for example browser/DOM tools) remain
    content observations when they otherwise succeeded.
    """

    structured_statuses: list[int] = []
    payload = result.get("payload")
    if isinstance(payload, Mapping):
        for key in ("status_code", "http_status", "status"):
            value = payload.get(key)
            if isinstance(value, int) or (
                isinstance(value, str) and value.strip().isdigit()
            ):
                candidate = int(value)
                if 100 <= candidate <= 599:
                    structured_statuses.append(candidate)
    if structured_statuses:
        return structured_statuses[-1] // 100 == 2
    summary = str(result.get("summary") or "")
    summary_statuses = [
        int(match.group(1))
        for match in re.finditer(
            r"(?:HTTP(?:/\d(?:\.\d)?)?|Status\s*:?)\s+(\d{3})\b",
            summary,
            flags=re.IGNORECASE,
        )
    ]
    # A followed redirect can serialize as ``302 ... 200 login page``. The
    # first status is the requested resource's response; the trailing 200 is
    # the redirect destination and does not prove the protected page content.
    return not summary_statuses or summary_statuses[0] // 100 == 2


def _result_http_status(result: Mapping[str, Any]) -> int:
    """Read the first structured response status from a tool result."""

    payload = result.get("payload")
    if isinstance(payload, Mapping):
        for key in ("status_code", "http_status", "status"):
            value = payload.get(key)
            if isinstance(value, int) or (
                isinstance(value, str) and value.strip().isdigit()
            ):
                candidate = int(value)
                if 100 <= candidate <= 599:
                    return candidate
    summary = str(result.get("summary") or "")
    match = re.search(
        r"(?:HTTP(?:/\d(?:\.\d)?)?|Status\s*:?)\s+(\d{3})\b",
        summary,
        flags=re.IGNORECASE,
    )
    return int(match.group(1)) if match else 0


def _record_auth_gated_retry_candidate(
    state: HostTargetLoopState,
    result: Mapping[str, Any],
) -> None:
    """Remember a single endpoint that answered only with an auth boundary.

    The model still chooses whether to retry. This record keeps the candidate
    visible after a later successful login instead of treating the 3xx/401/403
    transport as a completed content observation.
    """

    status = _result_http_status(result)
    if status not in {301, 302, 307, 308, 401, 403}:
        return
    arguments = (
        result.get("request_arguments")
        if isinstance(result.get("request_arguments"), Mapping)
        else {}
    )
    endpoint = _canonical_endpoint(
        arguments.get("url")
        or arguments.get("target")
        or arguments.get("endpoint")
        or arguments.get("uri")
    )
    if not endpoint:
        return
    method = str(arguments.get("method") or "GET").strip().upper() or "GET"
    target_state = dict(state.target_state)
    existing = {
        (
            _canonical_endpoint(row.get("endpoint")),
            str(row.get("method") or "GET").strip().upper(),
        ): dict(row)
        for row in target_state.get("post_auth_retry_surfaces") or ()
        if isinstance(row, Mapping)
    }
    existing[(endpoint, method)] = {
        "endpoint": endpoint,
        "method": method,
        "observed_status": status,
        "evidence_refs": _string_values(result.get("evidence_refs"))[:8],
        "reason": (
            "The request reached an authentication or redirect boundary without "
            "content; retry only after a reusable authenticated session exists."
        ),
    }
    target_state["post_auth_retry_surfaces"] = list(existing.values())[-32:]
    state.target_state = target_state
    state.memory.append(
        {
            "kind": "auth_gated_retry_candidate_recorded",
            "endpoint": endpoint,
            "method": method,
            "status": status,
            "turn_index": state.turn_index,
        }
    )


def _clear_auth_gated_retry_candidate(
    state: HostTargetLoopState,
    value: Any,
    *,
    method: str = "GET",
) -> None:
    endpoint = _canonical_endpoint(value)
    if not endpoint:
        return
    normalized_method = str(method or "GET").strip().upper() or "GET"
    target_state = dict(state.target_state)
    changed = False
    for key in (
        "post_auth_retry_surfaces",
        "authenticated_retry_candidates",
    ):
        rows = [
            dict(row)
            for row in target_state.get(key) or ()
            if isinstance(row, Mapping)
        ]
        retained = [
            row
            for row in rows
            if not (
                _canonical_endpoint(row.get("endpoint")) == endpoint
                and str(row.get("method") or "GET").strip().upper()
                == normalized_method
            )
        ]
        if len(retained) != len(rows):
            changed = True
            if retained:
                target_state[key] = retained
            else:
                target_state.pop(key, None)
    if changed:
        state.target_state = target_state


def _reviewed_applicability_keys(
    rows: Iterable[Any],
) -> set[tuple[str, str, str, str]]:
    """Keys with a usable model disposition, not merely a matching shell row."""

    reviewed: set[tuple[str, str, str, str]] = set()
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        key = _input_unit_key(row)
        if not all(key) or not _string_values(row.get("basis")):
            continue
        classes = _string_values(row.get("classes") or row.get("class"))
        narrowed = _string_values(row.get("narrowed") or row.get("narrowed_classes"))
        reason = str(row.get("reason") or "").strip()
        # Applicable classes are reviewable only with the evidence that made
        # them plausible.  An explicit no-applicability disposition needs a
        # reason instead; an empty record is still "nobody judged this".
        if classes or narrowed or reason:
            reviewed.add(key)
    return reviewed


def _terminal_hypothesis_review_keys(
    state: HostTargetLoopState,
) -> tuple[
    set[tuple[str, str, str, str]],
    set[tuple[str, str]],
]:
    """Return input and endpoint identities actually tested by terminal work.

    An accepted/refuted hypothesis is already stronger than an applicability
    judgement: it carries a target-bound attempt and Judge outcome. Requiring
    a second model-authored review of the same input created duplicate debt and
    made the Agent re-test work it had already completed.
    """

    terminal = _TERMINAL_OBLIGATION_STATUSES
    inputs: set[tuple[str, str, str, str]] = set()
    endpoints: set[tuple[str, str]] = set()
    for row in state.hypotheses:
        if not isinstance(row, Mapping):
            continue
        if str(row.get("status") or "").strip().lower() not in terminal:
            continue
        key = _input_unit_key(
            {
                "endpoint": row.get("target"),
                "method": row.get("method"),
                "location": row.get("location"),
                "name": row.get("parameter") or row.get("param"),
            }
        )
        if all(key):
            inputs.add(key)
        if key[0]:
            endpoints.add((key[0], key[1]))
    for row in state.obligations.values():
        if not isinstance(row, Mapping):
            continue
        if str(row.get("status") or "").strip().lower() not in terminal:
            continue
        key = _input_unit_key(
            {
                "endpoint": row.get("target"),
                "method": row.get("method"),
                "location": row.get("location"),
                "name": row.get("parameter") or row.get("param"),
            }
        )
        if all(key):
            inputs.add(key)
        if key[0]:
            endpoints.add((key[0], key[1]))
    return inputs, endpoints


def unresolved_surface_reviews(
    state: HostTargetLoopState,
    *,
    limit: int | None = 64,
    ledger: Any | None = None,
) -> list[dict[str, Any]]:
    """Nonterminal surface reviews projected by the canonical ledger."""

    from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger

    if ledger is None:
        canonical_state = state.model_copy(deep=True)
        _normalize_model_coverage_requirements(canonical_state)
        ledger = build_canonical_domain_ledger(canonical_state)
    by_identity = {
        (
            _canonical_endpoint(row.get("endpoint")),
            str(row.get("method") or "GET").strip().upper(),
        ): dict(row)
        for row in state.surface_review_records
        if isinstance(row, Mapping)
    }
    rows: list[dict[str, Any]] = []
    for debt in ledger.coverage_debt:
        if debt.kind != "surface_review":
            continue
        metadata = debt.metadata if isinstance(debt.metadata, Mapping) else {}
        basis = str(metadata.get("basis") or "").strip().lower()
        if basis != "nonterminal_surface_review":
            continue
        method = str(metadata.get("method") or "GET").strip().upper()
        rows.append(
            by_identity.get(
                (debt.target, method),
                {
                    "endpoint": debt.target,
                    "method": method,
                    "disposition": str(debt.metadata.get("disposition") or ""),
                    "reason": debt.reason,
                },
            )
        )
    return rows if limit is None else rows[: max(0, limit)]


def uncovered_candidate_inputs(
    state: HostTargetLoopState,
) -> list[dict[str, str]]:
    """Input surfaces still lacking a test or explicit disposition.

    The rule is class-agnostic: it never prescribes SQLi/XSS/etc. It only stops
    a target session from declaring itself complete while an input point found
    during reconnaissance has never been exercised or explained.
    """

    objective = (
        state.objective_scope
        if isinstance(state.objective_scope, Mapping)
        else {}
    )
    non_claim_classes = {
        canonical_class_name(item)
        for item in objective.get("non_claim_classes") or ()
    }
    non_claim_classes.update(
        {
            "authentication",
            "auth",
            "coverage",
            "endpoint",
            "info",
            "information_disclosure",
            "known_cve_candidates",
            "login_interface",
            "target_review",
            "technology",
            "waf",
        }
    )
    passive_parameters = {
        "login",
        "seccode",
        "seclev_submit",
        "submit",
    }
    candidates: dict[tuple[str, str, str], dict[str, str]] = {}
    surfaces = (
        state.target_state.get("candidate_surfaces")
        if isinstance(state.target_state, Mapping)
        else ()
    )
    for raw in surfaces or ():
        if not isinstance(raw, Mapping):
            continue
        parameter = str(
            raw.get("parameter") or raw.get("param") or ""
        ).strip()
        target = str(raw.get("target") or raw.get("url") or "").strip()
        method = str(raw.get("method") or "GET").strip().upper()
        claim_class = (
            str(raw.get("claim_class") or raw.get("claim_code") or "")
            .strip()
            .lower()
            .replace("-", "_")
        )
        if (
            not parameter
            or not target
            or parameter.casefold() in passive_parameters
            or claim_class in non_claim_classes
            or context_only_input_reason(raw)
        ):
            continue
        key = _surface_key(target, method, parameter)
        candidates.setdefault(
            key,
            {
                "surface_id": str(
                    raw.get("surface_id") or raw.get("id") or ""
                ),
                "target": target,
                "method": method,
                "parameter": parameter,
                "claim_class": claim_class,
            },
        )

    tested: set[tuple[str, str, str]] = set()
    for hypothesis in state.hypotheses:
        if not _string_values(hypothesis.get("evidence_refs")):
            continue
        tested.add(
            _surface_key(
                hypothesis.get("target"),
                hypothesis.get("method"),
                hypothesis.get("parameter"),
            )
        )
    for obligation in state.obligations.values():
        if str(obligation.get("status") or "").strip().lower() not in {
            "accepted",
            "refuted",
            "inconclusive",
            "not_attempted",
        }:
            continue
        tested.add(
            _surface_key(
                obligation.get("target"),
                obligation.get("method"),
                obligation.get("parameter"),
            )
        )
    # A successful form-login capability exercises all inputs on that form even
    # when credential values are intentionally redacted from evidence.
    for result in state.recent_results:
        if (
            str(result.get("tool_id") or "") == "web_login_form"
            and str(result.get("status") or "") == "success"
        ):
            arguments = (
                result.get("request_arguments")
                if isinstance(result.get("request_arguments"), Mapping)
                else {}
            )
            login_target = str(
                arguments.get("target") or arguments.get("url") or ""
            )
            login_key = _surface_key(login_target, "POST", "")
            for key in candidates:
                if key[0] == login_key[0] and key[1] == "POST":
                    tested.add(key)

    return [
        candidate
        for key, candidate in sorted(candidates.items())
        if not _surface_is_covered(key, tested)
    ]


def coverage_resolution_reading(
    state: HostTargetLoopState,
    *,
    ledger: Any | None = None,
) -> dict[str, Any]:
    """Project mechanism debt from the canonical domain ledger.

    This function must not reconstruct a second applicability truth from
    ``coverage_gaps``. It reads the same reducer used by settlement, reports and
    the UI, then expands the grouped mechanism debt back into model-visible
    work units.
    """

    from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger

    if ledger is None:
        canonical_state = state.model_copy(deep=True)
        _normalize_model_coverage_requirements(canonical_state)
        ledger = build_canonical_domain_ledger(canonical_state)
    accepted_state_surfaces = {
        (
            canonical_class_name(row.get("claim_class") or row.get("class")),
            _canonical_endpoint(row.get("target")),
        )
        for row in state.obligations.values()
        if isinstance(row, Mapping)
        and str(row.get("status") or "").strip().lower() == "accepted"
        and str(row.get("claim_class") or row.get("class") or "").strip()
        and canonical_class_name(row.get("claim_class") or row.get("class"))
        in {"csrf", "file_upload", "state_change"}
        and _canonical_endpoint(row.get("target"))
    }
    unresolved: list[dict[str, Any]] = []
    for debt in ledger.coverage_debt:
        if debt.kind != "mechanism":
            continue
        if (
            canonical_class_name(debt.mechanism_class),
            _canonical_endpoint(debt.target),
        ) in accepted_state_surfaces:
            # A terminal accepted verdict is stronger than a second model-authored
            # applicability judgement for the same class and target. Keep the
            # transport/inventory rows separate, but do not recreate mechanism debt
            # after the class has already been proven at that surface.
            continue
        units = debt.metadata.get("units") or ()
        if not units:
            units = (
                {
                    "endpoint": debt.target,
                    "method": "GET",
                    "location": "",
                    "name": "",
                },
            )
        for unit in units:
            unresolved.append(
                {
                    "class": debt.mechanism_class,
                    "effect_kind": debt.effect_kind or "custom",
                    "unit": dict(unit),
                    "basis": debt.reason
                    or "model applicability requires a verdict or justified narrowing",
                    "evidence_shape": (
                        tuple(debt.metadata.get("evidence_shapes") or ())[0]
                        if debt.metadata.get("evidence_shapes")
                        else proof_lane_contract(
                            debt.mechanism_class,
                            effect_kind=debt.effect_kind,
                        ).get("evidence_shape", "")
                    ),
                    "why": "; ".join(debt.metadata.get("observed_basis") or ()),
                }
            )
    total_count = ledger.mechanism_candidate_count
    resolved_count = ledger.resolved_mechanism_candidate_count
    return {
        "total_count": total_count,
        "resolved_count": resolved_count,
        "unresolved_count": len(unresolved),
        "ratio": round(resolved_count / total_count, 4) if total_count else 1.0,
        "unresolved": unresolved,
    }


def unresolved_coverage_requirements(
    state: HostTargetLoopState,
    *,
    ledger: Any | None = None,
) -> list[dict[str, Any]]:
    """Floor class/unit work that has neither a verdict nor a justified narrowing."""

    return list(
        coverage_resolution_reading(state, ledger=ledger)["unresolved"]
    )


def _normalize_model_coverage_requirements(state: HostTargetLoopState) -> None:
    """Move stage-level model declarations into durable Host ledger state."""

    guidance = state.coverage_gaps if isinstance(state.coverage_gaps, Mapping) else {}
    requirements = guidance.get("coverage_requirements")
    if not isinstance(requirements, list):
        requirements = guidance.get("work_orders") or []
    applicability = {
        _input_unit_key(row): dict(row)
        for row in state.applicability_records
        if isinstance(row, Mapping)
    }
    for raw in requirements:
        if not isinstance(raw, Mapping):
            continue
        if str(raw.get("class_basis") or "").strip().lower() != "model":
            continue
        unit = raw.get("unit") if isinstance(raw.get("unit"), Mapping) else raw
        normalized = _normalize_input_point(unit)
        if normalized is None or context_only_input_reason(normalized):
            continue
        candidate_class = canonical_class_name(raw.get("class"))
        if not candidate_class or candidate_class in _NON_CLAIM_COVERAGE_CLASSES:
            continue
        _merge_input_points(state, (normalized,), target=state.target)
        key = _input_unit_key(normalized)
        prior = applicability.get(key, {})
        basis = _string_values(
            [
                *(_string_values(prior.get("basis"))),
                *(_string_values(raw.get("basis"))),
                "stage1_model_requirement",
            ]
        )
        applicability[key] = {
            **prior,
            "endpoint": key[0],
            "method": key[1],
            "location": key[2],
            "name": key[3],
            "classes": list(
                dict.fromkeys(
                    (*_string_values(prior.get("classes")), candidate_class)
                )
            ),
            "narrowed": _string_values(
                prior.get("narrowed") or prior.get("narrowed_classes")
            ),
            "basis": list(basis),
            "reason": str(
                prior.get("reason")
                or "Stage-1 model proposed this mechanism for the observed input unit."
            ),
            "decided_by": str(prior.get("decided_by") or "stage1_model"),
        }
    state.applicability_records = list(applicability.values())[
        -_MAX_APPLICABILITY_RECORDS:
    ]


def _synchronize_target_graph(state: HostTargetLoopState) -> None:
    """Refresh the durable actor/resource graph from current typed facts."""

    state.target_graph = derive_target_graph(
        target=state.target,
        discovered_endpoints=state.discovered_endpoints,
        visited_endpoints=state.visited_endpoints,
        input_points=state.input_points,
        evidence_facts=state.evidence_facts,
        target_state=state.target_state,
    )


def _synchronize_coverage_guidance(state: HostTargetLoopState) -> None:
    """Derive live coverage readings from typed applicability and verdict state."""

    # Checkpoints created before semantic input identity existed may contain
    # both ``txtName`` and ``txtname``. Canonicalize the inventory before any
    # ledger/frontier projection so resume does not inherit duplicate debt.
    _merge_input_points(state, ())
    guidance = dict(state.coverage_gaps)
    # The inventory has three producers: Stage-1 coverage guidance, Host tool
    # bytes, and optional structured model discovery.  Merge all three before
    # deriving the finish gate so a newly discovered authenticated form cannot
    # disappear between checkpoints.
    inventory: dict[tuple[str, str, str, str], dict[str, Any]] = {}

    def add_inventory_row(row: Mapping[str, Any], *, prefer_existing: bool) -> None:
        normalized = _normalize_input_point(row)
        if normalized is None:
            return
        key = _input_semantic_key(normalized)
        existing = inventory.get(key)
        if existing is None:
            inventory[key] = normalized
            return
        if prefer_existing:
            return
        if _input_point_evidence_rank(normalized) > _input_point_evidence_rank(
            existing
        ):
            inventory[key] = normalized

    for row in state.input_points:
        if isinstance(row, Mapping):
            add_inventory_row(row, prefer_existing=False)
    for raw in guidance.get("unreviewed_units") or ():
        if isinstance(raw, Mapping):
            add_inventory_row(raw, prefer_existing=True)
    requirements = guidance.get("coverage_requirements")
    if not isinstance(requirements, list):
        requirements = guidance.get("work_orders") or []
    for raw in requirements:
        if not isinstance(raw, Mapping):
            continue
        unit = raw.get("unit") if isinstance(raw.get("unit"), Mapping) else raw
        add_inventory_row(unit, prefer_existing=True)

    state.input_points = _bounded_inventory_rows(
        state,
        kind="input_points",
        rows=inventory.values(),
        limit=_MAX_INPUT_POINTS,
    )
    # Stage-1 model declarations become durable applicability before any
    # derived frontier is read. Structural floor hints never enter.
    _normalize_model_coverage_requirements(state)
    tested_inputs, _tested_endpoints = _terminal_hypothesis_review_keys(state)
    reviewed = _reviewed_applicability_keys(state.applicability_records) | tested_inputs
    remaining_units = [
        row
        for key, row in inventory.items()
        if (
            key not in reviewed
            and not context_only_input_reason(row)
        )
    ]
    guidance["unreviewed_units"] = remaining_units[:40]
    guidance["unreviewed_unit_count"] = len(remaining_units)
    guidance["input_point_count"] = len(inventory)
    guidance["dynamic_input_unit_count"] = sum(
        1
        for row in state.input_points
        if str(row.get("tool_id") or "").strip()
    )
    context_only = context_only_input_units(state)
    guidance["context_only_input_count"] = len(context_only)
    guidance["context_only_units"] = context_only[:40]

    discovered = {
        _canonical_endpoint(row.get("endpoint")): dict(row)
        for row in state.discovered_endpoints
        if isinstance(row, Mapping) and _canonical_endpoint(row.get("endpoint"))
    }
    visited = {
        endpoint
        for endpoint in (
            _canonical_endpoint(value)
            for value in state.visited_endpoints
        )
        if endpoint
    }
    # `visited` is also discovery evidence.  A model may request a concrete URL
    # found in prose or a form action without the extractor adding a separate
    # discovered row; keeping only the extractor's list made the cockpit report
    # fewer discovered endpoints than visited endpoints.
    for endpoint in visited:
        discovered.setdefault(
            endpoint,
            {
                "endpoint": endpoint,
                "method": "GET",
                "source_ref": "observed_request",
            },
        )
    state.discovered_endpoints = _bounded_inventory_rows(
        state,
        kind="discovered_endpoints",
        rows=discovered.values(),
        limit=_MAX_DISCOVERED_ENDPOINTS,
    )
    _synchronize_target_graph(state)
    guidance["discovered_endpoint_count"] = len(discovered)
    guidance["visited_endpoint_count"] = len(visited)
    unresolved_reviews = unresolved_surface_reviews(state, limit=None)
    guidance["unresolved_surface_reviews"] = unresolved_reviews[:64]
    guidance["unresolved_surface_review_count"] = len(unresolved_reviews)
    guidance["uncovered_candidate_input_count"] = len(
        uncovered_candidate_inputs(state)
    )
    guidance["unresolved_durable_mutation_count"] = sum(
        1
        for row in state.durable_mutations
        if isinstance(row, Mapping)
        and str(row.get("cleanup_status") or "").lower() != "verified"
    )
    guidance["open_evidence_opportunity_count"] = len(
        open_evidence_opportunities(state, limit=None)
    )
    guidance["reviewed_endpoint_count"] = sum(
        1
        for row in state.surface_review_records
        if isinstance(row, Mapping)
        and _canonical_endpoint(row.get("endpoint"))
        and _string_values(row.get("basis"))
        and (str(row.get("reason") or "").strip() or str(row.get("disposition") or "").strip())
    )
    # Store the canonical finish-gate frontier, never a second endpoint
    # calculation.  The previous inline count omitted the root-endpoint rule and
    # left r54 at ``unvisited=1`` after the actual frontier was empty.
    unvisited_live = unvisited_surface_endpoints(state, limit=None)
    guidance["unvisited_endpoints"] = unvisited_live[:64]
    guidance["unvisited_endpoint_count"] = len(unvisited_live)
    target_state = dict(state.target_state)
    evidence_retry_candidates = {
        (
            _canonical_endpoint(row.get("endpoint")),
            str(row.get("method") or "GET").strip().upper(),
        ): dict(row)
        for row in target_state.get("post_auth_retry_surfaces") or ()
        if isinstance(row, Mapping) and _canonical_endpoint(row.get("endpoint"))
    }
    for fact in state.evidence_facts:
        if not isinstance(fact, Mapping):
            continue
        if str(fact.get("kind") or "") != "http_response":
            continue
        if bool(fact.get("session_attached")) or bool(fact.get("cookie_present")):
            continue
        fact_target = _canonical_endpoint(fact.get("target"))
        status_match = re.search(
            r"\bHTTP(?:/\S+)?\s+(\d{3})\b",
            str(fact.get("summary") or ""),
        )
        status = int(status_match.group(1)) if status_match else 0
        if not fact_target or status not in {301, 302, 307, 308}:
            continue
        method = str(fact.get("method") or "GET").strip().upper() or "GET"
        evidence_retry_candidates[(fact_target, method)] = {
            "endpoint": fact_target,
            "method": method,
            "observed_status": status,
            "evidence_refs": _string_values(fact.get("evidence_refs"))[:8],
            "reason": (
                "An anonymous redirect response from a saved checkpoint did not "
                "prove protected content; retry after authentication is available."
            ),
        }
    if evidence_retry_candidates:
        target_state["post_auth_retry_surfaces"] = list(
            evidence_retry_candidates.values()
        )[-32:]
    pending_retry_candidates = [
        dict(row)
        for row in target_state.get("post_auth_retry_surfaces") or ()
        if isinstance(row, Mapping) and _canonical_endpoint(row.get("endpoint"))
    ]
    auth_context = target_state.get("auth_context")
    auth_context = auth_context if isinstance(auth_context, Mapping) else {}
    has_authenticated_session = bool(
        _non_negative_int(auth_context.get("authenticated_session_count"))
        or _non_negative_int(auth_context.get("usable_session_count"))
        or any(
            isinstance(row, Mapping)
            and bool(row.get("authenticated"))
            and bool(row.get("usable", True))
            for row in auth_context.get("sessions") or ()
        )
    )
    if pending_retry_candidates and has_authenticated_session:
        merged_retry_candidates = {
            (
                _canonical_endpoint(row.get("endpoint")),
                str(row.get("method") or "GET").strip().upper(),
            ): dict(row)
            for row in (
                *(target_state.get("authenticated_retry_candidates") or ()),
                *pending_retry_candidates,
            )
            if isinstance(row, Mapping) and _canonical_endpoint(row.get("endpoint"))
        }
        target_state["authenticated_retry_candidates"] = list(
            merged_retry_candidates.values()
        )[-32:]
        target_state.pop("post_auth_retry_surfaces", None)
        state.target_state = target_state
        state.memory.append(
            {
                "kind": "authenticated_retry_candidates_promoted_on_reconcile",
                "count": len(merged_retry_candidates),
                "endpoints": [
                    str(row.get("endpoint") or "")
                    for row in list(merged_retry_candidates.values())[:16]
                ],
                "turn_index": state.turn_index,
            }
        )
    authenticated_retry_candidates = [
        dict(row)
        for row in target_state.get("authenticated_retry_candidates") or ()
        if isinstance(row, Mapping) and _canonical_endpoint(row.get("endpoint"))
    ]
    guidance["authenticated_retry_candidates"] = authenticated_retry_candidates[:32]
    guidance["authenticated_retry_candidate_count"] = len(
        authenticated_retry_candidates
    )
    # A successful GET plus recorded bytes is already a surface observation.
    # It is not a security-test debt merely because no worker hand-wrote a
    # disposition for a static page. Input-bearing endpoints remain covered by
    # unreviewed_units, and explicit blocked/duplicate reviews remain covered by
    # unresolved_surface_reviews.
    guidance["unreviewed_visited_endpoints"] = []
    guidance["unreviewed_visited_endpoint_count"] = 0

    objective = state.objective_scope if isinstance(state.objective_scope, Mapping) else {}
    non_claim_classes = {
        canonical_class_name(item)
        for item in objective.get("non_claim_classes") or ()
    }
    non_claim_classes.update(
        {"coverage", "target_review", "unclassified", "unknown"}
    )
    accepted_classes = {
        canonical_class_name(row.get("claim_class"))
        for row in state.obligations.values()
        if isinstance(row, Mapping)
        and str(row.get("status") or "").strip().lower() == "accepted"
        and str(row.get("claim_class") or "").strip()
        and canonical_class_name(row.get("claim_class"))
        not in non_claim_classes
    }
    guidance["claimed_class_count"] = len(accepted_classes)
    terminal_hypothesis_statuses = {
        "accepted",
        "refuted",
        "inconclusive",
        "not_attempted",
        "closed",
    }
    active_hypotheses = [
        {
            "id": str(row.get("id") or ""),
            "claim_class": str(row.get("claim_class") or row.get("class") or ""),
            "claim": _bounded_text(row.get("claim") or "", limit=240),
            "target": str(row.get("target") or ""),
            "method": str(row.get("method") or ""),
            "parameter": str(row.get("parameter") or ""),
            "status": str(row.get("status") or "hypothesis"),
        }
        for row in state.hypotheses
        if isinstance(row, Mapping)
        and str(row.get("status") or "hypothesis").strip().lower()
        not in terminal_hypothesis_statuses
    ][:32]
    # Stage-1's open-hypothesis list is a historical handoff snapshot.  Keep it
    # synchronized with the typed Host ledger; otherwise a run with every
    # hypothesis accepted still shows phantom open work in the prompt.
    guidance["open_hypotheses"] = active_hypotheses
    guidance["open_hypothesis_count"] = len(active_hypotheses)
    state.coverage_gaps = guidance
    # The finish gate derives open unit/class work from the latest
    # applicability records and Judge verdicts.  Persist that derived frontier
    # beside the Stage-1 guidance so every consumer sees the same live ledger.
    # The original ``coverage_requirements`` and ``work_orders`` remain intact
    # as the Stage-1 exploration suggestions they were.
    derived_requirements = unresolved_coverage_requirements(state)
    state.coverage_gaps = {
        **guidance,
        "unresolved_coverage_requirements": derived_requirements[:64],
        "unresolved_coverage_requirement_count": len(derived_requirements),
    }
    from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger

    canonical_ledger = build_canonical_domain_ledger(state)
    canonical_summary = canonical_ledger.coverage_summary()
    canonical_surface_debts = [
        debt
        for debt in canonical_ledger.coverage_debt
        if debt.kind == "surface_review"
    ]
    canonical_input_debts = [
        debt
        for debt in canonical_surface_debts
        if isinstance(debt.metadata, Mapping)
        and debt.metadata.get("basis") == "unreviewed_input"
    ]
    canonical_input_units = [
        dict(unit)
        for debt in canonical_input_debts
        if isinstance(debt.metadata, Mapping)
        for unit in (
            debt.metadata.get("units")
            if isinstance(debt.metadata.get("units"), (list, tuple))
            else (debt.metadata.get("unit"),)
        )
        if isinstance(unit, Mapping)
    ]
    canonical_endpoint_debts = [
        debt
        for debt in canonical_ledger.coverage_debt
        if debt.kind == "endpoint_visit"
    ]
    state.coverage_gaps = {
        **state.coverage_gaps,
        "canonical_coverage": canonical_summary,
        "coverage_debt_by_kind": canonical_summary["coverage_debt_by_kind"],
        "canonical_surface_review_debt_count": len(canonical_surface_debts),
        "unresolved_surface_review_count": len(canonical_surface_debts),
        "unresolved_surface_reviews": [
            debt.model_dump(mode="json") for debt in canonical_surface_debts[:40]
        ],
        "unreviewed_unit_count": len(canonical_input_units),
        "unreviewed_units": canonical_input_units[:40],
        "unvisited_endpoint_count": len(canonical_endpoint_debts),
        "unvisited_endpoints": [
            {
                "endpoint": debt.target,
                "method": str((debt.metadata or {}).get("method") or "GET")
                if isinstance(debt.metadata, Mapping)
                else "GET",
            }
            for debt in canonical_endpoint_debts[:64]
        ],
    }
    _synchronize_target_review_obligation(state)


def _completion_debt_partition(
    state: HostTargetLoopState,
    coverage_debts: Iterable[Any],
) -> tuple[list[Any], list[Any]]:
    """Apply the completion policy once to canonical coverage debt.

    The returned lists are the only blocking/deferrable split used by target
    review, finish and terminal consistency checks. Keeping a second ad-hoc
    interpretation in any one of those paths caused deferred static surfaces to
    block forever after they had been intentionally deferred during proof.
    """

    debt_rows = list(coverage_debts)
    if (
        bool(state.objective_scope.get("benchmark_mode"))
        and objective_contract_outcome(state).get("satisfied")
    ):
        # A completed objective turns exploratory coverage into residual risk,
        # but it cannot waive target-integrity work. Cleanup/readback, an
        # unreachable target and inventory loss remain blocking facts.
        integrity_kinds = {
            "mutation",
            "finding_contract",
            "inventory_overflow",
            "target_unreachable",
        }
        blocking = [
            debt
            for debt in debt_rows
            if str(getattr(debt, "kind", "") or "") in integrity_kinds
        ]
        deferrable = [
            debt
            for debt in debt_rows
            if str(getattr(debt, "kind", "") or "") not in integrity_kinds
        ]
        return blocking, deferrable
    policy = state.completion_policy
    blocking_kinds = set(policy.blocking_debt_kinds)
    peer_endpoints = tuple(
        _canonical_endpoint(row.get("endpoint"))
        for row in state.discovered_endpoints
        if isinstance(row, Mapping) and _canonical_endpoint(row.get("endpoint"))
    )
    blocking: list[Any] = []
    deferrable: list[Any] = []
    for debt in debt_rows:
        metadata = debt.metadata if isinstance(debt.metadata, Mapping) else {}
        basis = str(metadata.get("basis") or "").strip().lower()
        explicit_record = _valid_explicit_deferral_for_debt(state, debt)
        deferred = explicit_record is not None
        if explicit_record is not None:
            # A model-authored deferral is risk acceptance, not proof. The debt
            # remains in the canonical ledger and is marked explicitly below.
            deferred = True
        elif policy.mode == "coverage_complete":
            deferred = False
        elif debt.kind not in blocking_kinds:
            deferred = True
        elif (
            policy.defer_visited_static_surfaces
            and debt.kind == "surface_review"
            and basis == "visited_without_surface_review"
        ):
            deferred = True
        elif debt.kind == "endpoint_visit":
            priority, _reasons = surface_frontier_priority(
                debt.target,
                method=str(metadata.get("method") or "GET"),
                peer_endpoints=peer_endpoints,
                source_ref=str(metadata.get("source_ref") or ""),
                source_kind=str(metadata.get("source_kind") or ""),
                priority_hint=str(metadata.get("priority") or ""),
            )
            deferred = priority < policy.deferred_endpoint_priority_floor
        (deferrable if deferred else blocking).append(debt)
    return blocking, deferrable


_EXPLICIT_DEFERRAL_DEBT_KINDS = frozenset(
    {"surface_review", "mechanism", "evidence_triage", "endpoint_visit"}
)


def _known_evidence_aliases_for_state(state: HostTargetLoopState) -> set[str]:
    """Every evidence identity that a model deferral may cite."""

    refs = [str(value) for value in state.evidence_refs if str(value)]
    refs.extend(str(value) for value in state.evidence_index if str(value))
    for row in state.evidence_facts:
        if not isinstance(row, Mapping):
            continue
        refs.extend(_string_values(row.get("evidence_refs")))
        refs.extend(_string_values(row.get("evidence_ref")))
    return _evidence_reference_aliases(tuple(refs))


def _target_bound_evidence_aliases_for_state(
    state: HostTargetLoopState,
    target: Any,
) -> set[str]:
    """Evidence aliases whose current run row is bound to ``target``."""

    normalized_target = _canonical_endpoint(target)
    if not normalized_target:
        return set()
    refs: list[str] = []
    for row in state.evidence_facts:
        if not isinstance(row, Mapping):
            continue
        if _canonical_endpoint(row.get("target") or row.get("endpoint")) != normalized_target:
            continue
        refs.extend(_string_values(row.get("evidence_refs")))
        refs.extend(_string_values(row.get("evidence_ref")))
    for evidence_ref, row in state.evidence_index.items():
        if not isinstance(row, Mapping):
            continue
        binding = (
            row.get("target_binding")
            if isinstance(row.get("target_binding"), Mapping)
            else {}
        )
        row_target = (
            row.get("target")
            or row.get("endpoint")
            or binding.get("url")
        )
        if _canonical_endpoint(row_target) != normalized_target:
            continue
        refs.append(str(evidence_ref))
        refs.extend(_string_values(row.get("evidence_refs")))
        refs.extend(_string_values(row.get("evidence_ref")))
    return _evidence_reference_aliases(tuple(refs))


def _debt_method(debt: Any) -> str:
    metadata = debt.metadata if isinstance(debt.metadata, Mapping) else {}
    return str(metadata.get("method") or "GET").strip().upper()


def _coverage_debt_identity_aliases(debt: Any) -> frozenset[str]:
    """Canonical debt id plus prior ids retained by deterministic merging."""

    metadata = debt.metadata if isinstance(debt.metadata, Mapping) else {}
    return frozenset(
        value
        for value in (
            str(getattr(debt, "debt_id", "") or "").strip(),
            *(
                str(item).strip()
                for item in metadata.get("merged_debt_ids") or ()
            ),
        )
        if value
    )


def _valid_explicit_deferral_for_debt(
    state: HostTargetLoopState,
    debt: Any,
) -> dict[str, Any] | None:
    """Return an exact, platform-valid risk acceptance for ``debt``.

    Records are intentionally matched by immutable ledger identity, not by URL
    or prose similarity. A stale record cannot defer a regenerated or different
    debt, and evidence aliases must still resolve in the current run.
    """

    debt_id = str(getattr(debt, "debt_id", "") or "").strip()
    if not debt_id:
        return None
    debt_ids = _coverage_debt_identity_aliases(debt)
    record = next(
        (
            row
            for row in state.deferred_coverage_records
            if isinstance(row, Mapping)
            and str(row.get("debt_id") or "").strip() in debt_ids
        ),
        None,
    )
    if not isinstance(record, Mapping):
        return None
    policy = state.completion_policy
    kind = str(getattr(debt, "kind", "") or "").strip().lower()
    if (
        policy.mode != "risk_saturation"
        or not policy.allow_partial_completion
        or kind not in _EXPLICIT_DEFERRAL_DEBT_KINDS
        or str(record.get("kind") or "").strip().lower() != kind
        or _canonical_endpoint(record.get("target"))
        != _canonical_endpoint(getattr(debt, "target", ""))
        or canonical_class_name(record.get("mechanism_class"))
        != canonical_class_name(getattr(debt, "mechanism_class", ""))
        or str(record.get("method") or "GET").strip().upper() != _debt_method(debt)
    ):
        return None
    if not str(record.get("reason") or "").strip():
        return None
    if not str(record.get("unresolved_effect") or "").strip():
        return None
    if not str(record.get("risk_rationale") or "").strip():
        return None
    if not _string_values(record.get("basis")):
        return None
    evidence_refs = _string_values(record.get("evidence_refs"))
    if not evidence_refs:
        return None
    if not _evidence_reference_aliases(tuple(evidence_refs)).intersection(
        _target_bound_evidence_aliases_for_state(
            state,
            getattr(debt, "target", ""),
        )
    ):
        return None
    return dict(record)


def _normalize_explicit_deferrals(
    state: HostTargetLoopState,
    rows: Iterable[Any],
) -> list[dict[str, Any]]:
    """Fail closed on fabricated or policy-ineligible coverage deferrals."""

    from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger

    debts = {
        str(debt.debt_id): debt
        for debt in build_canonical_domain_ledger(state.model_copy(deep=True)).coverage_debt
    }
    alias_targets: dict[str, set[str]] = {}
    for canonical_id, debt in debts.items():
        for alias in _coverage_debt_identity_aliases(debt):
            alias_targets.setdefault(alias, set()).add(canonical_id)
    known_evidence = _known_evidence_aliases_for_state(state)
    existing = {
        str(row.get("debt_id") or ""): dict(row)
        for row in state.deferred_coverage_records
        if isinstance(row, Mapping) and str(row.get("debt_id") or "")
    }
    accepted: list[dict[str, Any]] = []
    seen: set[str] = set()
    policy = state.completion_policy
    for index, raw in enumerate(rows):
        if not isinstance(raw, Mapping):
            raise ValueError(f"deferred_coverage_record_must_be_object:{index}")
        requested_debt_id = str(
            raw.get("debt_id") or raw.get("coverage_debt_id") or ""
        ).strip()
        if not requested_debt_id:
            raise ValueError(f"deferred_coverage_record_requires_debt_id:{index}")
        matches = alias_targets.get(requested_debt_id) or set()
        if len(matches) > 1:
            raise ValueError(
                f"ambiguous_deferred_coverage_debt_alias:{requested_debt_id}"
            )
        debt_id = next(iter(matches), "")
        if not debt_id:
            raise ValueError(
                f"deferred_coverage_debt_identity_mismatch:{requested_debt_id}"
            )
        if debt_id in seen:
            raise ValueError(f"duplicate_deferred_coverage_debt_id:{debt_id}")
        seen.add(debt_id)
        debt = debts.get(debt_id)
        if debt is None:
            raise ValueError(f"deferred_coverage_debt_identity_mismatch:{debt_id}")
        kind = str(debt.kind or "").strip().lower()
        target = _canonical_endpoint(debt.target)
        mechanism_class = canonical_class_name(debt.mechanism_class)
        method = _debt_method(debt)
        supplied_kind = str(raw.get("kind") or kind).strip().lower()
        supplied_target = _canonical_endpoint(raw.get("target") or target)
        supplied_class = canonical_class_name(
            raw.get("mechanism_class") or mechanism_class
        )
        supplied_method = str(raw.get("method") or method).strip().upper()
        if (
            supplied_kind != kind
            or supplied_target != target
            or supplied_class != mechanism_class
            or supplied_method != method
        ):
            raise ValueError(f"deferred_coverage_debt_identity_mismatch:{debt_id}")
        if policy.mode != "risk_saturation" or not policy.allow_partial_completion:
            raise ValueError(
                f"deferred_coverage_risk_acceptance_not_permitted:{debt_id}"
            )
        if kind not in _EXPLICIT_DEFERRAL_DEBT_KINDS:
            raise ValueError(f"deferred_coverage_debt_not_deferable:{debt_id}:{kind}")
        basis = _string_values(raw.get("basis"))
        evidence_refs = list(
            dict.fromkeys(
                (
                    *_string_values(raw.get("evidence_refs")),
                    *_string_values(raw.get("evidence_ref")),
                    *(
                        item
                        for item in basis
                        if str(item).startswith(
                            ("ev_", "ev-", "evidence_", "evidence-")
                        )
                    ),
                )
            )
        )
        reason = _bounded_text(raw.get("reason") or "", limit=800)
        unresolved_effect = _bounded_text(
            raw.get("unresolved_effect")
            or raw.get("unresolved_work")
            or "",
            limit=800,
        )
        risk_rationale = _bounded_text(
            raw.get("risk_rationale")
            or raw.get("risk_reason")
            or "",
            limit=800,
        )
        if not basis or not reason or not unresolved_effect or not risk_rationale:
            raise ValueError(f"deferred_coverage_record_incomplete:{debt_id}")
        if not evidence_refs:
            raise ValueError(f"deferred_coverage_record_requires_evidence:{debt_id}")
        if not _evidence_reference_aliases(tuple(evidence_refs)).intersection(
            known_evidence
        ):
            raise ValueError(
                f"deferred_coverage_record_unknown_evidence:{debt_id}"
            )
        if not _evidence_reference_aliases(tuple(evidence_refs)).intersection(
            _target_bound_evidence_aliases_for_state(state, target)
        ):
            raise ValueError(
                f"deferred_coverage_record_requires_target_bound_evidence:{debt_id}"
            )
        normalized = {
            "schema_version": "netsec.host_coverage_deferral/1",
            "debt_id": debt_id,
            "kind": kind,
            "target": target,
            "method": method,
            "mechanism_class": mechanism_class,
            "reason": reason,
            "basis": basis[:12],
            "evidence_refs": evidence_refs[:16],
            "unresolved_effect": unresolved_effect,
            "risk_rationale": risk_rationale,
            "decided_by": "model",
            "validated_by": "platform",
            "turn_index": state.turn_index,
        }
        prior = existing.get(debt_id)
        if prior is not None:
            ignored_keys = {
                "schema_version",
                "turn_index",
                "decided_by",
                "validated_by",
            }
            comparable_prior = {
                key: value for key, value in prior.items() if key not in ignored_keys
            }
            comparable_new = {
                key: value for key, value in normalized.items() if key not in ignored_keys
            }
            if comparable_prior != comparable_new:
                raise ValueError(
                    f"terminal_deferred_coverage_record_cannot_be_mutated:{debt_id}"
                )
            normalized = prior
        accepted.append(normalized)
    return accepted


def _record_explicit_deferrals(
    state: HostTargetLoopState,
    rows: Iterable[Any],
) -> list[dict[str, Any]]:
    normalized = _normalize_explicit_deferrals(state, rows)
    if not normalized:
        return []
    by_id = {
        str(row.get("debt_id") or ""): dict(row)
        for row in state.deferred_coverage_records
        if isinstance(row, Mapping) and str(row.get("debt_id") or "")
    }
    for row in normalized:
        by_id[str(row["debt_id"])] = row
    state.deferred_coverage_records = list(by_id.values())[
        -_MAX_DISCOVERED_ENDPOINTS:
    ]
    state.memory.append(
        {
            "kind": "coverage_explicitly_deferred",
            "debt_ids": [str(row["debt_id"]) for row in normalized],
            "deferred_count": len(normalized),
            "instruction": (
                "These debts remain unresolved coverage risk. They are not "
                "proven, refuted, or completed."
            ),
            "turn_index": state.turn_index,
        }
    )
    return normalized


def _settlement_disposition_debts(
    settlement: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Blocking debts that a tool-free applicability/surface review can close."""

    return [
        dict(row)
        for row in settlement.get("blocking_debts") or ()
        if isinstance(row, Mapping)
        and str(row.get("kind") or "")
        in {"surface_review", "mechanism", "evidence_triage"}
    ]


def _settlement_has_followup_turn(state: HostTargetLoopState) -> bool:
    """Whether another model turn remains inside the settlement allowance."""

    if not bool(state.budget.get("settlement_mode")):
        return True
    proof_limit = _non_negative_int(
        state.budget.get("proof_budget_handoff_turn")
        or state.budget.get("settlement_basis_max_turns")
        or state.budget.get("max_turns")
    )
    settlement_turns = _non_negative_int(
        state.budget.get("max_settlement_turns")
    )
    if proof_limit <= 0 or settlement_turns <= 0:
        return True
    return _non_negative_int(state.turn_index) + 1 < proof_limit + settlement_turns


def _compact_coverage_debt(
    debt: Any,
    explicit_deferral: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    row = {
        "debt_id": str(debt.debt_id or ""),
        "kind": str(debt.kind or ""),
        "target": str(debt.target or ""),
        "mechanism_class": str(debt.mechanism_class or ""),
        "reason": str(debt.reason or ""),
        "basis": str((debt.metadata or {}).get("basis") or "")
        if isinstance(debt.metadata, Mapping)
        else "",
    }
    if isinstance(explicit_deferral, Mapping):
        row.update(
            {
                "disposition": "explicit_deferral",
                "deferral_reason": str(explicit_deferral.get("reason") or ""),
                "unresolved_effect": str(
                    explicit_deferral.get("unresolved_effect") or ""
                ),
                "risk_rationale": str(
                    explicit_deferral.get("risk_rationale") or ""
                ),
                "evidence_refs": _string_values(
                    explicit_deferral.get("evidence_refs")
                ),
            }
        )
    return row


def _synchronize_target_review_obligation(state: HostTargetLoopState) -> None:
    """Close target review from coverage facts, never from the first finding."""

    review_id = "obligation:objective:target_review"
    review = state.obligations.get(review_id)
    if not isinstance(review, Mapping):
        return
    if str(review.get("status") or "").strip().lower() in {
        "accepted",
        "refuted",
        "inconclusive",
        "not_attempted",
    }:
        # Coverage debt can be discovered after a review reaches a terminal
        # disposition. Reopening the same obligation is terminal resurrection;
        # the debt remains authoritative and still blocks finish independently.
        return
    benchmark_mode = bool(state.objective_scope.get("benchmark_mode"))
    objective_block = ""
    objective_outcome: dict[str, Any] = {}
    if benchmark_mode:
        if not state.objective_contract:
            objective_block = "objective_contract_required"
        else:
            objective_outcome = objective_contract_outcome(state)
            if not bool(objective_outcome.get("satisfied")):
                objective_block = (
                    "objective_contract_open:"
                    + str(objective_outcome.get("status") or "open")
                )
    from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger

    # Exclude the target-review obligation itself so its temporary ``testing``
    # state cannot make the canonical ledger report its own proof debt. Every
    # other debt, including open hypotheses and evidence triage, remains live.
    candidate_state = state.model_copy(deep=True)
    candidate_state.obligations.pop(review_id, None)
    ledger = build_canonical_domain_ledger(candidate_state)
    blocking, deferrable = _completion_debt_partition(
        candidate_state,
        ledger.coverage_debt,
    )
    debt_counts: dict[str, int] = {}
    for debt in blocking:
        debt_counts[debt.kind] = debt_counts.get(debt.kind, 0) + 1
    deferred_counts: dict[str, int] = {}
    for debt in deferrable:
        deferred_counts[debt.kind] = deferred_counts.get(debt.kind, 0) + 1
    complete = not blocking and not objective_block
    updated = dict(review)
    if complete:
        updated.update(
            {
                "status": "accepted",
                "decided_by": "coverage_gate",
                "reason": (
                    "No blocking coverage or proof debt remains."
                    + (
                        " Deferred low-value debt: "
                        + json.dumps(deferred_counts, sort_keys=True)
                        if deferred_counts
                        else ""
                    )
                ),
                "resolved_by": "coverage_frontier_complete",
                "deferred_debt_counts": deferred_counts,
                "objective_outcome": objective_outcome,
            }
        )
    elif objective_block:
        updated.update(
            {
                "status": "testing",
                "decided_by": "objective_gate",
                "reason": (
                    f"Finite objective remains open: {objective_block}."
                    + (
                        " Coverage debt: "
                        + json.dumps(debt_counts, sort_keys=True)
                        if debt_counts
                        else ""
                    )
                ),
                "deferred_debt_counts": deferred_counts,
                "objective_outcome": objective_outcome,
            }
        )
        updated.pop("resolved_by", None)
    else:
        updated.update(
            {
                "status": "testing",
                "decided_by": "coverage_gate",
                "reason": "Coverage remains open: " + json.dumps(debt_counts, sort_keys=True),
                "deferred_debt_counts": deferred_counts,
            }
        )
        updated.pop("resolved_by", None)
    state.obligations[review_id] = updated


def context_only_input_units(
    state: HostTargetLoopState,
) -> list[dict[str, Any]]:
    """Observed controls that are context, not vulnerability sinks."""

    rows: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for raw in state.input_points:
        if not isinstance(raw, Mapping):
            continue
        normalized = _normalize_input_point(raw)
        if normalized is None:
            continue
        reason = context_only_input_reason(normalized)
        if not reason:
            continue
        key = _input_unit_key(normalized)
        rows[key] = {
            "endpoint": key[0],
            "method": key[1],
            "location": key[2],
            "name": key[3],
            "declared_type": str(normalized.get("declared_type") or ""),
            "basis": reason,
        }
    return list(rows.values())


def unreviewed_applicability_units(
    state: HostTargetLoopState,
    *,
    limit: int | None = 40,
    ledger: Any | None = None,
) -> list[dict[str, Any]]:
    """Input-review debt projected by the canonical domain ledger."""

    from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger

    if ledger is None:
        canonical_state = state.model_copy(deep=True)
        _normalize_model_coverage_requirements(canonical_state)
        ledger = build_canonical_domain_ledger(canonical_state)
    inventory = {
        _input_unit_key(row): dict(row)
        for row in state.input_points
        if isinstance(row, Mapping) and all(_input_unit_key(row))
    }
    input_order = {key: index for index, key in enumerate(inventory)}
    unresolved: list[dict[str, Any]] = []
    for debt in ledger.coverage_debt:
        if (
            debt.kind != "surface_review"
            or debt.metadata.get("basis") != "unreviewed_input"
        ):
            continue
        units = (
            debt.metadata.get("units")
            if isinstance(debt.metadata.get("units"), (list, tuple))
            else (debt.metadata.get("unit"),)
        )
        for unit in units:
            if not isinstance(unit, Mapping):
                continue
            key = _input_unit_key(unit)
            row = inventory.get(key, {})
            unresolved.append(
                {
                    "endpoint": key[0],
                    "method": key[1],
                    "location": key[2],
                    "name": key[3],
                    "source_ref": str(row.get("source_ref") or ""),
                }
            )
    unresolved.sort(
        key=lambda row: input_order.get(
            _input_unit_key(row),
            len(input_order),
        )
    )
    return unresolved if limit is None else unresolved[: max(0, limit)]


def unvisited_surface_endpoints(
    state: HostTargetLoopState,
    *,
    limit: int | None = 64,
    ledger: Any | None = None,
) -> list[dict[str, Any]]:
    """Rank endpoint-visit debt projected by the canonical domain ledger."""

    from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger

    ledger = ledger or build_canonical_domain_ledger(state.model_copy(deep=True))
    wanted = {
        (debt.target.casefold(), str(debt.metadata.get("method") or "GET").upper())
        for debt in ledger.coverage_debt
        if debt.kind == "endpoint_visit"
    }
    peer_endpoints = [
        str(row.get("endpoint") or "")
        for row in state.input_points
        if isinstance(row, Mapping) and str(row.get("endpoint") or "").strip()
    ]
    peer_endpoints.extend(
        str(row.get("target") or "")
        for row in state.obligations.values()
        if isinstance(row, Mapping) and str(row.get("target") or "").strip()
    )
    unvisited: list[tuple[int, dict[str, Any]]] = []
    seen: set[str] = set()
    for row in state.discovered_endpoints:
        if not isinstance(row, Mapping):
            continue
        endpoint = _canonical_endpoint(row.get("endpoint"))
        method = str(row.get("method") or "GET").upper()
        if (
            not endpoint
            or (endpoint, method) in seen
            or _is_placeholder_endpoint(endpoint)
            or (endpoint.casefold(), method) not in wanted
        ):
            continue
        seen.add((endpoint, method))
        source_ref = str(row.get("source_ref") or "")
        priority, priority_reasons = surface_frontier_priority(
            endpoint,
            method=method,
            peer_endpoints=peer_endpoints,
            source_ref=source_ref,
            source_kind=str(row.get("source_kind") or ""),
            priority_hint=str(row.get("priority") or ""),
        )
        surface_row = {
            "endpoint": endpoint,
            "method": method,
            "source_ref": source_ref,
            "frontier_priority": priority,
            "frontier_reasons": list(priority_reasons),
        }
        if str(row.get("source_kind") or "").strip():
            surface_row["source_kind"] = str(row["source_kind"])
        if str(row.get("priority") or "").strip():
            surface_row["priority"] = str(row["priority"])
        unvisited.append((priority, surface_row))
    ordered = [row for _, row in sorted(unvisited, key=lambda item: (-item[0], item[1]["endpoint"], item[1]["method"]))]
    return ordered if limit is None else ordered[: max(0, limit)]


def unreviewed_visited_endpoints(
    state: HostTargetLoopState,
    *,
    limit: int | None = 64,
) -> list[dict[str, Any]]:
    """Compatibility reading; a successful visit is already an observation.

    Static page review used to become a mandatory model-authored disposition,
    which turned dozens of known pages into bookkeeping debt. Input-bearing
    endpoints are still tracked unit-by-unit and explicit blocked reviews still
    remain debts. Keep this function for old callers without letting its old
    semantics create completion gates.
    """

    _ = (state, limit)
    return []


def settlement_reading(state: HostTargetLoopState) -> dict[str, Any]:
    """Return the canonical coverage frontier used to declare completion.

    ``complete`` and ``debt_count`` come from the same persisted domain ledger
    that the Host prompt, report and UI project. The legacy diagnostic lists are
    retained for bounded explanations, but they can no longer add up to a
    second completion truth.
    """

    canonical_state = state.model_copy(deep=True)
    _synchronize_coverage_guidance(canonical_state)
    from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger

    domain_ledger = build_canonical_domain_ledger(canonical_state)
    objective_outcome = objective_contract_outcome(
        canonical_state,
        ledger=domain_ledger,
    )
    objective_satisfied = bool(objective_outcome.get("satisfied"))
    benchmark_mode = bool(canonical_state.objective_scope.get("benchmark_mode"))
    canonical_counts: dict[str, int] = {}
    for debt in domain_ledger.coverage_debt:
        canonical_counts[debt.kind] = canonical_counts.get(debt.kind, 0) + 1
    open_ids = list(open_obligation_ids(canonical_state))
    uncovered = uncovered_candidate_inputs(canonical_state)
    resolution = coverage_resolution_reading(canonical_state, ledger=domain_ledger)
    unresolved = list(resolution.get("unresolved") or ())
    unreviewed = unreviewed_applicability_units(
        canonical_state, limit=None, ledger=domain_ledger
    )
    unvisited = unvisited_surface_endpoints(
        canonical_state, limit=None, ledger=domain_ledger
    )
    unresolved_mutations = [
        dict(row)
        for row in canonical_state.durable_mutations
        if isinstance(row, Mapping)
        and str(row.get("cleanup_status") or "").lower() != "verified"
    ]
    unresolved_reviews = unresolved_surface_reviews(
        canonical_state, limit=None, ledger=domain_ledger
    )
    unreviewed_visited = unreviewed_visited_endpoints(canonical_state, limit=None)
    counts = {
        "proof": canonical_counts.get("proof", 0),
        "mechanism": canonical_counts.get("mechanism", 0),
        "surface_review": canonical_counts.get("surface_review", 0),
        "endpoint_visit": canonical_counts.get("endpoint_visit", 0),
        "mutation": canonical_counts.get("mutation", 0),
        "finding_contract": canonical_counts.get("finding_contract", 0),
        "evidence_triage": canonical_counts.get("evidence_triage", 0),
        "inventory_overflow": canonical_counts.get("inventory_overflow", 0),
        "target_unreachable": canonical_counts.get("target_unreachable", 0),
        "total": len(domain_ledger.coverage_debt),
    }
    debt_count = len(domain_ledger.coverage_debt)
    policy = canonical_state.completion_policy
    blocking_rows, deferrable_rows = _completion_debt_partition(
        canonical_state,
        domain_ledger.coverage_debt,
    )
    ready_obligations, ready_opportunities = claim_ready_ids(canonical_state)
    blocking_debts = [_compact_coverage_debt(debt) for debt in blocking_rows]
    deferrable_debts = [
        _compact_coverage_debt(
            debt,
            _valid_explicit_deferral_for_debt(canonical_state, debt),
        )
        for debt in deferrable_rows
    ]
    explicit_deferrals = [
        row for row in deferrable_debts if row.get("disposition") == "explicit_deferral"
    ]
    claim_ready_residual = bool(
        objective_satisfied and (ready_obligations or ready_opportunities)
    )
    exploration_frontier_clear = (
        not open_ids
        and not ready_obligations
        and not ready_opportunities
    )
    completion_frontier_clear = (
        objective_satisfied if benchmark_mode else exploration_frontier_clear
    )
    safe_to_finish = (
        not blocking_debts
        and not unresolved_mutations
        and completion_frontier_clear
        and (policy.allow_partial_completion or debt_count == 0)
    )
    return {
        "schema_version": "netsec.host_settlement_reading/1",
        "complete": debt_count == 0,
        "safe_to_finish": safe_to_finish,
        "debt_count": debt_count,
        "blocking_debt_count": len(blocking_debts),
        "deferrable_debt_count": len(deferrable_debts),
        "explicit_deferral_debt_count": len(explicit_deferrals),
        "planned_deferral_debt_count": len(deferrable_debts)
        - len(explicit_deferrals),
        "accepted_finding_count": len(domain_ledger.findings),
        "blocking_debts": blocking_debts[:64],
        "deferrable_debts": deferrable_debts[:64],
        "explicit_deferrals": explicit_deferrals[:64],
        "completion_policy": policy.model_dump(mode="json"),
        "counts": counts,
        "open_obligation_ids": open_ids,
        "uncovered_candidate_inputs": uncovered,
        "unresolved_coverage_requirements": unresolved,
        "unreviewed_applicability_units": unreviewed,
        "unvisited_surface_endpoints": unvisited,
        "unresolved_surface_reviews": unresolved_reviews,
        "unresolved_durable_mutations": unresolved_mutations,
        "unreviewed_visited_endpoints": unreviewed_visited,
        "claim_ready_obligation_ids": ready_obligations,
        "claim_ready_opportunity_ids": ready_opportunities,
        "claim_ready_count": len(ready_obligations) + len(ready_opportunities),
        "objective_contract_outcome": objective_outcome,
        "objective_satisfied": objective_satisfied,
        "claim_ready_residual": claim_ready_residual,
        "coverage_resolution": resolution,
        "canonical_coverage": domain_ledger.coverage_summary(),
        "target_unreachable": bool(canonical_counts.get("target_unreachable")),
    }


def settlement_ready_for_finish(state: HostTargetLoopState) -> bool:
    """Whether every live completion condition is already satisfied."""

    reading = settlement_reading(state)
    # `complete` describes the coverage-debt ledger; it is not a second
    # completion authority. Unresolved mutation cleanup, stale claim-ready
    # work and other live safety facts are represented only by safe_to_finish.
    return bool(reading["safe_to_finish"])


def _terminal_claim_covers_opportunity(
    state: HostTargetLoopState,
    opportunity: Mapping[str, Any],
) -> bool:
    """Whether an exact opportunity already reached a terminal Judge decision.

    Refuted and exhausted revisions intentionally keep their evidence visible as
    ``evidence_triage`` debt. They must not also remain claim-ready forever, or a
    truthful partial finish can never complete after the settlement freeze.
    """

    target = _canonical_endpoint(opportunity.get("target"))
    references = _evidence_reference_aliases(opportunity.get("evidence_refs"))
    suggested = {
        canonical_class_name(value)
        for value in _string_values(opportunity.get("suggested_claim_classes"))
        if canonical_class_name(value)
    }
    if not target or not references:
        return False
    method = str(opportunity.get("method") or "GET").strip().upper()
    parameter = str(opportunity.get("parameter") or "").strip().casefold()
    obligations = state.obligations
    rows = (
        *state.hypotheses,
        *(obligations.values() if isinstance(obligations, Mapping) else ()),
    )
    terminal_statuses = {"accepted", "refuted", "inconclusive", "not_attempted", "closed"}
    matching: list[Mapping[str, Any]] = []
    for raw in rows:
        if not isinstance(raw, Mapping):
            continue
        if _canonical_endpoint(raw.get("target")) != target:
            continue
        claim_class = canonical_class_name(
            raw.get("claim_class") or raw.get("class")
        )
        if suggested and claim_class not in suggested:
            continue
        row_method = str(raw.get("method") or "").strip().upper()
        if row_method and row_method != method:
            continue
        row_parameter = str(raw.get("parameter") or raw.get("param") or "").strip().casefold()
        if parameter and row_parameter and row_parameter != parameter:
            continue
        matching.append(raw)
    if not matching:
        return False
    if any(
        str(raw.get("status") or "").strip().lower() not in terminal_statuses
        for raw in matching
    ):
        return False
    terminal_references = set().union(
        *(
            _evidence_reference_aliases(raw.get("evidence_refs") or raw.get("basis"))
            for raw in matching
        )
    )
    if not references.intersection(terminal_references):
        return False
    feedback_by_obligation = {
        str(row.get("obligation_id") or "").strip(): row
        for row in state.judge_feedback
        if isinstance(row, Mapping)
        and str(row.get("obligation_id") or "").strip()
    }
    if not references.issubset(terminal_references):
        # Stronger/new evidence on the same surface is a distinct Judge
        # generation, even when an older verdict is terminal.
        return False
    salvageable_supported_core = any(
        bool(
            str(
                raw.get("judge_supported_core")
                or (
                    feedback_by_obligation.get(str(raw.get("id") or ""), {}).get(
                        "supported_core"
                    )
                )
                or ""
            ).strip()
        )
        for raw in matching
    )
    if not salvageable_supported_core:
        # A plain exact refutation is terminal. Reopening the same conservative
        # evidence would create an unbounded Judge loop.
        return True
    candidate_drafts = [
        row
        for row in opportunity.get("candidate_claim_drafts") or ()
        if isinstance(row, Mapping)
    ]
    if not candidate_drafts:
        # No conservative draft exists. The terminal Judge decision is the last
        # model-owned attempt, and the evidence remains visible as triage debt.
        return True
    if any(
        str(raw.get("status") or "").strip().lower() == "accepted"
        for raw in matching
    ):
        return True
    opportunity_id = str(opportunity.get("opportunity_id") or "").strip()
    if not opportunity_id:
        return False
    record_missing_ids = _judge_record_missing_obligation_ids(state)
    source_rows = [
        raw
        for raw in matching
        if str(raw.get("source_opportunity_id") or "").strip() == opportunity_id
        and str(raw.get("safe_draft_policy_version") or "").strip()
        == _SAFE_CLAIM_DRAFT_POLICY_VERSION
    ]
    return any(
        int(raw.get("safe_draft_generation") or 1) >= 2
        or str(raw.get("id") or "").strip() not in record_missing_ids
        for raw in source_rows
    )


def claim_ready_ids(
    state: HostTargetLoopState,
) -> tuple[list[str], list[str]]:
    """Return claim-ready obligations and target-bound opportunity IDs.

    Settlement may end partial, but it must not discard evidence that is
    already sufficient for independent Judge review. The prompt and finish
    gate use this same definition of ready work.
    """

    obligation_ids = [
        obligation_id
        for obligation_id, row in state.obligations.items()
        if isinstance(row, Mapping)
        and (
            str(row.get("status") or "").strip().lower() == "ready_for_claim"
            or (
                str(row.get("status") or "").strip().lower() == "needs_evidence"
                and bool(row.get("retry_open"))
            )
        )
    ]
    opportunity_ids = [
        str(row.get("opportunity_id") or "")
        for row in open_evidence_opportunities(state, limit=None)
        if str(row.get("opportunity_id") or "")
        and _string_values(row.get("evidence_refs"))
        # Strong evidence is not automatically claim-ready. A mechanism only
        # enters the settlement triage queue once its typed proof plan has no
        # missing evidence kinds. Unready opportunities stay visible as proof
        # and coverage work instead of becoming unsupported claim obligations.
        and bool(row.get("claim_ready"))
        and not _terminal_claim_covers_opportunity(state, row)
    ]
    return obligation_ids, list(dict.fromkeys(opportunity_ids))


def reconcile_host_terminal_outcome(
    state: HostTargetLoopState,
    *,
    worker_status: str,
    reason: str = "",
    prior_terminal_status: str = "",
) -> HostTargetLoopState:
    """Make persisted Host state agree with the worker's terminal outcome.

    A terminal run record is authoritative.  A worker may legitimately discover
    that a graph-produced ``finished`` state is partial during its final audit.
    In that case the durable state must be downgraded rather than leaving the
    report/UI with ``host_target_terminal_status=finished`` beside a
    ``budget_exhausted`` run.
    """

    requested = (
        "finished" if str(worker_status or "").strip() == "finished" else str(worker_status or "").strip()
    )
    if requested not in {
        "finished",
        "budget_exhausted",
        "contract_repair_exhausted",
        "failed",
        "cancelled",
    }:
        return state
    current = str(state.terminal_status or "").strip().lower()
    prior = str(prior_terminal_status or "").strip().lower()
    persisted_finished_needs_downgrade = bool(
        requested != "finished"
        and prior == "finished"
        and current == requested
    )
    if (
        current == requested and not persisted_finished_needs_downgrade
    ) or requested == "finished":
        return state
    update = state.model_copy(deep=True)
    if current != requested:
        update.terminal_status = requested
    update.loop_condition = ""
    update.budget["completion_state_reconciled_from"] = prior or current or "unset"
    update.budget["completion_state_reconciliation"] = (
        "worker_terminal_outcome_overrides_host_state"
    )
    update.budget["exhausted_reason"] = (
        "target_unreachable"
        if requested == "budget_exhausted"
        and bool(update.budget.get("target_unreachable"))
        else str(reason or requested)
    )
    if requested == "budget_exhausted":
        disposition = str(update.budget.get("coverage_disposition") or "")
        if not disposition.startswith("partial_"):
            update.budget["coverage_disposition"] = "partial_at_runtime_completion"
    return update


def _recover_missing_native_tool_call(
    state: HostTargetLoopState,
    turn: Mapping[str, Any],
) -> tuple[HostTargetLoopState, str]:
    """Keep an invalid provider tool intent inside bounded Agent recovery.

    Proof work gets a small native-call recovery window. Settlement is a
    different failure domain: target tools are already frozen, so a tool intent
    must be corrected immediately and must not consume the generic model-contract
    or claim-repair allowances.
    """

    update = state.model_copy(deep=True)
    update.turn_index += 1
    settlement_recovery = bool(update.budget.get("settlement_mode"))
    miss_count = (
        _non_negative_int(update.budget.get("native_tool_call_miss_count")) + 1
    )
    update.budget["native_tool_call_miss_count"] = miss_count
    if settlement_recovery:
        update.budget["settlement_control_recovery_count"] = (
            _non_negative_int(
                update.budget.get("settlement_control_recovery_count")
            )
            + 1
        )
    else:
        update.budget["decision_loop_breaker_count"] = (
            _non_negative_int(update.budget.get("decision_loop_breaker_count")) + 1
        )
        update.budget["model_contract_failures"] = (
            _non_negative_int(update.budget.get("model_contract_failures")) + 1
        )
    update.pending_tool_calls = []
    update.loop_condition = ""
    prompt_metrics = turn.get("_host_target_prompt_metrics")
    if isinstance(prompt_metrics, Mapping):
        _record_context_metric(update, prompt_metrics)
    model_usage = turn.get("_host_target_model_usage") or turn.get("usage")
    if isinstance(model_usage, Mapping):
        update.model_usage = _merge_model_usage(update.model_usage, model_usage)
    critical_recovery = (
        False
        if settlement_recovery
        else _critical_state_recovery_pending(update, turn)
    )
    miss_limit = (
        1
        if settlement_recovery
        else (
            _CRITICAL_NATIVE_TOOL_CALL_MISS_LIMIT
            if critical_recovery
            else _NATIVE_TOOL_CALL_MISS_LIMIT
        )
    )
    update.memory.append(
        {
            "kind": (
                "settlement_control_recovery"
                if settlement_recovery
                else "native_tool_call_missing"
            ),
            "attempt": miss_count,
            "turn_index": update.turn_index,
            "decision_reason": _bounded_text(str(turn.get("reason") or ""), limit=240),
            "critical_state_recovery": critical_recovery,
        }
    )
    if settlement_recovery and miss_count <= miss_limit:
        instruction = (
            "New target probes are frozen in settlement. execute_tools is valid only "
            "when every call is resource_read on an existing artifact; never use "
            "request_gate. Submit claims that are already supported by cited "
            "evidence, use record_state only for already-observed applicability "
            "or surface dispositions, or finish with truthful partial debt."
        )
    elif miss_count < miss_limit:
        instruction = (
            "The decision was execute_tools but contained no native tool call. "
            + (
                "A failed or uncertain state mutation is still pending. Do not "
                "repeat the prose reason: emit http_state_change_workflow with "
                "exact baseline/change/readback/rollback JSON, or read the exact "
                "receipt with resource_read before choosing another action."
                if critical_recovery
                else "Emit a real provider-native tool call, or choose submit_claims, "
                "record_state, or finish when that is the actual next state."
            )
        )
    elif miss_count < miss_limit:
        instruction = (
            "Native target tools remain available because a critical state-recovery "
            "transaction is pending. Emit exactly one provider-native call now. "
            "Do not summarize or repeat the intended action in prose."
        )
    elif miss_count == miss_limit:
        update.budget["settlement_mode"] = True
        update.budget["settlement_auto_triggered_reason"] = (
            "native_tool_call_contract_missing"
        )
        update.budget["native_tool_call_recovery_limit"] = miss_limit
        update.budget["native_tool_call_critical_recovery"] = critical_recovery
        instruction = (
            "Native target tools are now frozen after a repeated no-call response. "
            "Submit every already-supported claim; otherwise finish truthfully. "
            "Do not return execute_tools again."
        )
    else:
        _terminalize_unresolved_obligations(
            update,
            reason="native_tool_call_contract_exhausted",
        )
        settlement = settlement_reading(update)
        update.terminal_status = "finished"
        update.loop_condition = FINISH
        update.budget["completion_mode"] = "truthful_partial_finish"
        update.budget["completion_blocking_debt_count"] = int(
            settlement.get("blocking_debt_count") or 0
        )
        update.budget["completion_deferred_debt_count"] = int(
            settlement.get("deferrable_debt_count") or 0
        )
        update.budget["completion_mode"] = (
            "truthful_partial_finish"
            if update.budget["completion_blocking_debt_count"]
            else "deferred_low_value_coverage"
        )
        instruction = (
            "The provider failed to produce a native tool call after bounded "
            "recovery. The session is closing as a truthful partial result."
        )
    recovery_message = {
        "role": "user",
        "content": json.dumps(
            {
                "kind": "native_tool_call_recovery",
                "attempt": miss_count,
                "instruction": instruction,
            },
            ensure_ascii=False,
            sort_keys=True,
        ),
    }
    replace_prior = False
    if update.transcript:
        prior = update.transcript[-1]
        if isinstance(prior, Mapping) and prior.get("role") == "user":
            try:
                parsed_prior = json.loads(str(prior.get("content") or "{}"))
            except (TypeError, ValueError):
                parsed_prior = {}
            replace_prior = (
                isinstance(parsed_prior, Mapping)
                and parsed_prior.get("kind") == "native_tool_call_recovery"
            )
    if replace_prior:
        update.transcript[-1] = recovery_message
    else:
        update.transcript.append(recovery_message)
    return update, ""


def _critical_state_recovery_pending(
    state: HostTargetLoopState,
    turn: Mapping[str, Any],
) -> bool:
    """Whether a no-call retry is protecting an uncertain durable mutation."""

    for mutation in reversed(state.durable_mutations[-12:]):
        if not isinstance(mutation, Mapping):
            continue
        if str(mutation.get("cleanup_status") or "").strip().lower() == "verified":
            continue
        if bool(mutation.get("change_verified")) and not bool(
            mutation.get("rollback_verified")
        ):
            return True
        if bool(mutation.get("readback_present")) and not bool(
            mutation.get("restored_to_baseline")
        ):
            return True
    reason = str(turn.get("reason") or "").casefold()
    recovery_markers = (
        "rollback",
        "restore",
        "credential",
        "password",
        "state change",
        "state-change",
        "workflow receipt",
        "mutation",
    )
    if any(marker in reason for marker in recovery_markers):
        return True
    for result in reversed(state.recent_results[-6:]):
        if not isinstance(result, Mapping):
            continue
        if str(result.get("tool_id") or "") != "http_state_change_workflow":
            continue
        if str(result.get("status") or "").strip().lower() in {
            "failed",
            "invalid_arguments",
        }:
            return True
    return False


def _claim_submission_batch_signature(claims: Iterable[Any]) -> str:
    return hashlib.sha256(
        json.dumps(
            [
                {
                    "obligation_id": str(claim.get("obligation_id") or ""),
                    "claim_class": str(
                        claim.get("claim_class") or claim.get("class") or ""
                    ),
                    "target": str(claim.get("target") or ""),
                    "evidence_refs": sorted(
                        _string_values(
                            claim.get("evidence_refs")
                            or claim.get("evidence_ref")
                        )
                    ),
                }
                for claim in claims
                if isinstance(claim, Mapping)
            ],
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()


def _claim_submission_semantic_signature(claims: Iterable[Any]) -> str:
    """Identify resubmission of the same bound claim semantics.

    Evidence refs and report prose legitimately change while a model repairs a
    claim. They do not turn an already-terminal obligation into new proof work.
    R115 repeatedly resubmitted one accepted revision with a growing set of
    citations, bypassing the exact-batch breaker until sixteen turns had been
    consumed. Bind the semantic key to the resolved obligation and observed
    subject instead.
    """

    rows = []
    for claim in claims:
        if not isinstance(claim, Mapping):
            continue
        row = {
            "obligation_id": str(claim.get("obligation_id") or "").strip(),
            "claim_class": canonical_class_name(
                claim.get("claim_class") or claim.get("class") or ""
            ),
            "claim_kind": str(claim.get("claim_kind") or claim.get("kind") or "")
            .strip()
            .lower(),
            "target": str(claim.get("target") or "").strip().rstrip("/"),
            "method": str(claim.get("method") or "").strip().upper(),
            "parameter": str(
                claim.get("parameter") or claim.get("param") or ""
            ).strip(),
        }
        if any(row.values()):
            rows.append(row)
    if not rows:
        return ""
    return hashlib.sha256(
        json.dumps(
            sorted(
                rows,
                key=lambda item: (
                    item["obligation_id"],
                    item["claim_class"],
                    item["claim_kind"],
                    item["target"],
                    item["method"],
                    item["parameter"],
                ),
            ),
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()


def _claim_batch_in_terminal_submission_cooldown(
    state: HostTargetLoopState,
    turn: Mapping[str, Any],
) -> bool:
    cooldown_ids = {
        str(item).strip()
        for item in state.budget.get("claim_submission_cooldown_obligation_ids")
        or ()
        if str(item).strip()
    }
    if not cooldown_ids:
        return False
    claims = [
        row
        for row in turn.get("claim_submissions") or ()
        if isinstance(row, Mapping)
    ]
    if not claims:
        return False
    resolved: list[str] = []
    for claim in claims:
        reference = str(
            claim.get("obligation_id")
            or claim.get("obligation_ref")
            or ""
        ).strip()
        obligation_id = _resolve_obligation_reference(state, reference, claim)
        if not obligation_id:
            return False
        resolved.append(obligation_id)
    return bool(resolved) and all(item in cooldown_ids for item in resolved)


def _claim_batch_in_binding_cooldown(
    state: HostTargetLoopState,
    turn: Mapping[str, Any],
) -> bool:
    cooldown_ids = {
        str(item).strip()
        for item in state.budget.get("claim_binding_cooldown_obligation_ids") or ()
        if str(item).strip()
    }
    cooldown_until = _non_negative_int(
        state.budget.get("claim_binding_cooldown_until_turn")
    )
    if not cooldown_ids or state.turn_index >= cooldown_until:
        return False
    resolved: list[str] = []
    for claim in turn.get("claim_submissions") or ():
        if not isinstance(claim, Mapping):
            continue
        reference = str(
            claim.get("obligation_id") or claim.get("obligation_ref") or ""
        ).strip()
        obligation_id = _resolve_obligation_reference(state, reference, claim)
        if not obligation_id:
            return False
        resolved.append(obligation_id)
    return bool(resolved) and all(item in cooldown_ids for item in resolved)


def _recover_claim_binding_cooldown(
    state: HostTargetLoopState,
    turn: Mapping[str, Any],
) -> tuple[HostTargetLoopState, str]:
    update = state.model_copy(deep=True)
    update.turn_index += 1
    update.loop_condition = ""
    update.pending_tool_calls = []
    update.budget["claim_binding_cooldown_rejections"] = (
        _non_negative_int(update.budget.get("claim_binding_cooldown_rejections")) + 1
    )
    update.memory.append(
        {
            "kind": "claim_binding_cooldown_enforced",
            "obligation_ids": list(
                update.budget.get("claim_binding_cooldown_obligation_ids") or ()
            ),
            "cooldown_until_turn": _non_negative_int(
                update.budget.get("claim_binding_cooldown_until_turn")
            ),
            "turn_index": update.turn_index,
        }
    )
    update.transcript.append(
        {
            "role": "user",
            "content": json.dumps(
                {
                    "kind": "claim_binding_cooldown",
                    "instruction": (
                        "The same obligation identity conflict is in cooldown. Do not "
                        "resubmit it with an alias or a different unrelated target. Use "
                        "the exact obligation target/method/parameter/class from state, "
                        "or continue the target proof lane that can justify the claim."
                    ),
                    "decision_reason": _bounded_text(
                        str(turn.get("reason") or ""), limit=240
                    ),
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        }
    )
    return update, ""


def _claim_lane_surface_signature(
    claim_class: Any,
    target: Any,
    method: Any,
    parameter: Any,
) -> str:
    normalized_class = canonical_class_name(claim_class)
    normalized_target = _canonical_endpoint(target).casefold()
    normalized_method = str(method or "GET").strip().upper()
    normalized_parameter = str(parameter or "").strip().casefold()
    if not normalized_class or not normalized_target:
        return ""
    return "\x1f".join(
        (normalized_class, normalized_target, normalized_method, normalized_parameter)
    )


def _mark_settlement_truthful_partial(
    state: HostTargetLoopState,
    *,
    turn: Mapping[str, Any],
    claim_ready_obligation_ids: Iterable[str] = (),
    claim_ready_opportunity_ids: Iterable[str] = (),
    reason: str,
) -> None:
    """Close a frozen-tool settlement as an explicit partial result.

    This is used only after the model has decided to finish. It never accepts a
    claim, changes target evidence, or marks coverage complete. Exact unresolved
    debts and unsubmitted claim-ready identities remain in the terminal reading.
    """

    unresolved_obligation_ids = _terminalize_unresolved_obligations(
        state,
        reason="model_finished_partial_after_tools_frozen",
    )
    settlement = settlement_reading(state)
    partial_closeout = turn.get("partial_closeout")
    partial_closeout = (
        dict(partial_closeout)
        if isinstance(partial_closeout, Mapping)
        else {}
    )
    unsubmitted_obligations = list(
        dict.fromkeys(str(item) for item in claim_ready_obligation_ids if str(item))
    )
    unsubmitted_opportunities = list(
        dict.fromkeys(str(item) for item in claim_ready_opportunity_ids if str(item))
    )
    state.budget["settlement_model_partial_finish"] = True
    state.budget["settlement_partial_closeout_reason"] = _bounded_text(
        reason,
        limit=240,
    )
    state.budget["settlement_partial_closeout_turn_reason"] = _bounded_text(
        str(turn.get("reason") or ""),
        limit=600,
    )
    if partial_closeout:
        state.budget["settlement_partial_closeout"] = partial_closeout
    state.budget["completion_mode"] = "truthful_partial_finish"
    state.budget["coverage_disposition"] = "partial_after_model_finish"
    state.budget["settlement_unresolved_obligation_ids"] = list(
        unresolved_obligation_ids
    )
    state.budget["settlement_unsubmitted_claim_ready_obligation_ids"] = (
        unsubmitted_obligations
    )
    state.budget["settlement_unsubmitted_claim_ready_opportunity_ids"] = (
        unsubmitted_opportunities
    )
    state.budget["completion_blocking_debt_count"] = int(
        settlement.get("blocking_debt_count") or 0
    )
    state.budget["completion_deferred_debt_count"] = int(
        settlement.get("deferrable_debt_count") or 0
    )
    state.memory.append(
        {
            "kind": "settlement_model_partial_finish",
            "reason": _bounded_text(reason, limit=240),
            "turn_reason": _bounded_text(str(turn.get("reason") or ""), limit=600),
            "unresolved_obligation_ids": list(unresolved_obligation_ids),
            "unsubmitted_claim_ready_obligation_ids": unsubmitted_obligations,
            "unsubmitted_claim_ready_opportunity_ids": unsubmitted_opportunities,
            "blocking_debt_count": settlement["blocking_debt_count"],
            "deferrable_debt_count": settlement["deferrable_debt_count"],
            "turn_index": state.turn_index,
        }
    )


def validate_agent_decision_turn(
    state: HostTargetLoopState,
    turn: dict[str, Any],
) -> tuple[HostTargetLoopState, str]:
    """Apply one model-authored turn and return the next loop condition."""

    array_fields = (
        "tool_calls",
        "claim_submissions",
        "hypothesis_updates",
        "obligation_updates",
        "memory_updates",
        "source_usage",
        "input_unit_updates",
        "surface_endpoint_updates",
        "target_resource_updates",
        "target_relation_updates",
        "target_flow_updates",
        "surface_review_records",
        "applicability_records",
    )
    for field in array_fields:
        value = turn.get(field)
        if value is not None and not isinstance(value, (list, tuple)):
            # Model output is an untrusted provider payload. A scalar here is a
            # repairable contract error, not a Host loop crash: list(7)
            # previously escaped validation as TypeError and killed the whole
            # r52 run after all six obligations had already been accepted.
            raise ValueError(
                f"model_field_must_be_array:{field}:{type(value).__name__}"
            )

    decision = str(turn.get("decision") or "").strip()
    if decision not in {
        "execute_tools",
        "request_gate",
        "submit_claims",
        "record_state",
        "finish",
    }:
        raise ValueError(f"unknown Host Agent decision {decision!r}")
    if decision == "submit_claims" and _claim_batch_in_binding_cooldown(state, turn):
        return _recover_claim_binding_cooldown(state, turn)
    if (
        decision == "submit_claims"
        and bool(state.budget.get("semantic_duplicate_breaker_tripped"))
        and state.turn_index
        < _non_negative_int(
            state.budget.get("claim_submission_cooldown_until_turn")
        )
        and _claim_submission_batch_signature(
            turn.get("claim_submissions") or ()
        )
        == str(state.budget.get("semantic_duplicate_submit_signature") or "")
    ):
        raise ValueError("claim_submission_cooldown_active")
    if (
        decision == "submit_claims"
        and bool(state.budget.get("semantic_duplicate_breaker_tripped"))
        and state.turn_index
        < _non_negative_int(
            state.budget.get("claim_submission_cooldown_until_turn")
        )
        and _claim_batch_in_terminal_submission_cooldown(state, turn)
    ):
        raise ValueError("claim_submission_cooldown_active")
    if decision == "execute_tools" and not list(turn.get("tool_calls") or ()):
        # Providers occasionally label a pure typed-state update as execute_tools.
        # The payload, not the label, determines whether target execution happened.
        if list(turn.get("hypothesis_updates") or ()):
            decision = "record_state"
            turn = {**turn, "_provider_control_hypothesis_updates": True}
        elif any(
            list(turn.get(key) or ())
            for key in (
                "surface_review_records",
                "deferred_coverage_records",
                "applicability_records",
                "input_unit_updates",
                "surface_endpoint_updates",
                "target_resource_updates",
                "target_relation_updates",
                "target_flow_updates",
            )
        ):
            decision = "record_state"
        elif list(turn.get("claim_submissions") or ()):
            decision = "submit_claims"
        if decision == "execute_tools":
            return _recover_missing_native_tool_call(state, turn)
    settlement_read_only_attempt = bool(
        decision == "execute_tools" and _settlement_read_only_tool_calls(turn)
    )
    if bool(state.budget.get("settlement_mode")) and (
        (decision in {"execute_tools", "request_gate"} and not settlement_read_only_attempt)
        or (
            decision == "record_state"
            and not _settlement_record_state_is_disposition_only(state, turn)
        )
    ):
        if decision in {"execute_tools", "request_gate"}:
            return _recover_missing_native_tool_call(state, turn)
        if decision == "record_state" and not any(
            list(turn.get(key) or ())
            for key in (
                "hypothesis_updates",
                "claim_submissions",
                "input_unit_updates",
                "surface_endpoint_updates",
                "target_resource_updates",
                "target_relation_updates",
                "target_flow_updates",
                "applicability_records",
                "surface_review_records",
                "deferred_coverage_records",
            )
        ):
            # A no-op record_state cannot mutate settlement truth. Finish is the
            # truthful action and avoids burning contract-repair turns.
            decision = "finish"
            turn = {**turn, "_settlement_empty_record_state_promoted": True}
        else:
            raise ValueError(f"settlement_decision_not_allowed:{decision}")

    update = _copy_state_for_node(state)
    journal_row = redact_secrets(
        {
            "schema_version": "netsec.host_model_decision_journal/1",
            "turn_index": state.turn_index + 1,
            "phase_label": str(turn.get("phase_label") or state.phase_label or ""),
            "observed_decision": str(turn.get("decision") or "").strip(),
            "effective_decision": decision,
            **{
                key: value
                for key, value in turn.items()
                if not str(key).startswith("_")
            },
        }
    )
    journal_row = dict(journal_row) if isinstance(journal_row, Mapping) else {}
    journal_turn = _non_negative_int(journal_row.get("turn_index"))
    update.decision_journal = [
        row
        for row in update.decision_journal[-127:]
        if not (
            isinstance(row, Mapping)
            and _non_negative_int(row.get("turn_index")) == journal_turn
        )
    ]
    update.decision_journal.append(journal_row)
    provider_context = turn.get("_host_target_context_message")
    if (
        isinstance(provider_context, Mapping)
        and isinstance(provider_context.get("content"), str)
    ):
        context_turn = int(
            provider_context.get("context_turn_index")
            if provider_context.get("context_turn_index") is not None
            else state.turn_index
        )
        context_record = {
            **dict(provider_context),
            "context_replay_safe": True,
            "context_turn_index": context_turn,
        }
        if not any(
            isinstance(row, Mapping)
            and bool(row.get("context_replay_safe"))
            and str(row.get("content") or "") == str(context_record.get("content") or "")
            and _non_negative_int(row.get("context_turn_index")) == context_turn
            for row in update.transcript
        ):
            # The provider context is part of the conversation that produced the
            # next assistant/tool messages. Persisting it at its original
            # position preserves a reusable provider prefix instead of replacing
            # a full mutable workboard at the end of every turn.
            update.transcript.append(context_record)
    coverage_ledger_before = _coverage_ledger_signature(update)
    typed_work_ledger_before = _typed_work_ledger_signature(update)
    coverage_gap_count_before = _remaining_coverage_gap_count(update)
    # The current typed state is a bounded provider-only tail. Only durable
    # assistant decisions and tool deltas enter append-only history; retaining
    # every full state snapshot made later prompts repeat the same workboard and
    # grow without adding decision information.
    update.turn_index += 1
    update.budget.pop("native_tool_call_miss_count", None)
    settlement_mode = bool(state.budget.get("settlement_mode"))
    no_tool_repair = bool(state.budget.get("contract_repair_without_tools"))
    if decision in {"execute_tools", "request_gate"} and no_tool_repair:
        raise ValueError("contract_repair_without_tools_forbids_tool_actions")
    settlement_artifact_read = bool(
        decision == "execute_tools"
        and settlement_mode
        and _settlement_read_only_tool_calls(turn)
    )
    if (
        decision in {"execute_tools", "request_gate"}
        and settlement_mode
        and not settlement_artifact_read
    ):
        raise ValueError("settlement_allows_only_resource_read")
    if (
        update.budget.get("coverage_lane_required_candidates")
        and not settlement_mode
    ):
        progressed_keys = _coverage_lane_progress_keys(update, turn)
        if not progressed_keys and not no_tool_repair and not bool(
            update.budget.get("claim_repair_active")
        ):
            miss_count = (
                _non_negative_int(update.budget.get("coverage_lane_miss_count")) + 1
            )
            if miss_count >= 2:
                # Coverage debt is platform-owned state, but selecting the next
                # proof lane remains model-owned. Repeated misses yield the
                # frontier and record an advisory instead of rejecting a valid
                # target action and creating a platform-vs-model control loop.
                _defer_coverage_lane(
                    update,
                    reason="model_owned_exploration_after_two_breadth_misses",
                )
                update.budget["coverage_lane_advisory_count"] = (
                    _non_negative_int(
                        update.budget.get("coverage_lane_advisory_count")
                    )
                    + 1
                )
            else:
                update.budget["coverage_lane_miss_count"] = miss_count
                update.memory.append(
                    {
                        "kind": "coverage_breadth_deferred_pending",
                        "miss_count": miss_count,
                        "turn_index": update.turn_index,
                    }
                )
        if progressed_keys:
            update.budget.pop("coverage_lane_required_candidates", None)
            update.budget.pop("coverage_lane_required_signature", None)
            update.budget.pop("coverage_lane_deferred_candidates", None)
            update.budget.pop("coverage_lane_cooldown_until_turn", None)
            update.budget.pop("coverage_lane_defer_count", None)
            update.budget.pop("coverage_lane_miss_count", None)
            update.budget["coverage_lane_candidate_ages"] = {
                str(key): value
                for key, value in dict(
                    update.budget.get("coverage_lane_candidate_ages") or {}
                ).items()
                if str(key) not in progressed_keys
            }
            update.budget["coverage_lane_starvation_count"] = 0
    if (
        decision == "request_gate"
        and str(update.risk_mode or "").strip().lower()
        in {"open_mode", "lab_expansive"}
    ):
        raise ValueError("request_gate_forbidden_in_open_mode")
    proposed_phase = str(
        turn.get("phase_label") or update.phase_label
    ).strip().lower()
    if proposed_phase in _PHASE_LABELS:
        update.phase_label = proposed_phase
    update.pending_tool_calls = []
    update.pending_gate = {}
    update.claim_submissions = []
    if (
        decision == "submit_claims"
        and not list(turn.get("claim_submissions") or ())
        and not any(
            isinstance(row, Mapping)
            and (
                str(row.get("status") or "").strip().lower() == "ready_for_claim"
                or (
                    str(row.get("status") or "").strip().lower() == "needs_evidence"
                    and bool(row.get("retry_open"))
                )
            )
            for row in update.obligations.values()
        )
        and settlement_reading(update).get("complete")
    ):
        decision = "finish"
        update.budget["empty_claim_auto_finish_reason"] = (
            "no_ready_obligations_and_frontier_complete"
        )
        update.memory.append(
            {
                "kind": "empty_claim_auto_finish",
                "turn_index": update.turn_index,
            }
        )
    update.loop_condition = decision
    coverage_gap_message: dict[str, Any] | None = None
    cooldown_gap_message: dict[str, Any] | None = None
    if decision == "submit_claims":
        update.loop_condition = VERIFY_CLAIMS
    elif decision == "request_gate":
        update.loop_condition = HUMAN_GATE
    elif decision == "record_state":
        update.loop_condition = ""
    elif decision == "finish":
        update.loop_condition = FINISH

    hypothesis_updates = list(turn.get("hypothesis_updates") or ())
    obligation_updates = list(turn.get("obligation_updates") or ())
    memory_updates = list(turn.get("memory_updates") or ())
    source_usage_updates = list(turn.get("source_usage") or ())
    input_unit_updates = list(turn.get("input_unit_updates") or ())
    surface_endpoint_updates = list(turn.get("surface_endpoint_updates") or ())
    target_resource_updates = list(turn.get("target_resource_updates") or ())
    target_relation_updates = list(turn.get("target_relation_updates") or ())
    target_flow_updates = list(turn.get("target_flow_updates") or ())
    surface_review_updates = list(turn.get("surface_review_records") or ())
    deferred_coverage_updates = list(turn.get("deferred_coverage_records") or ())
    if decision == "record_state" and any(
        _non_negative_int(turn.get(key)) > 0
        for key in (
            "applicability_update_count",
            "surface_review_update_count",
            "deferred_coverage_update_count",
            "input_unit_update_count",
            "surface_endpoint_update_count",
            "target_resource_update_count",
            "target_relation_update_count",
            "target_flow_update_count",
        )
    ) and not any(
        isinstance(turn.get(key), list) and bool(turn.get(key))
        for key in (
            "applicability_records",
            "surface_review_records",
            "deferred_coverage_records",
            "input_unit_updates",
            "surface_endpoint_updates",
            "target_resource_updates",
            "target_relation_updates",
            "target_flow_updates",
        )
    ):
        raise ValueError("record_state_summary_without_records")
    if decision == "record_state":
        no_tool_contract_repair = bool(
            update.budget.get("contract_repair_without_tools")
        )
        allow_provider_hypothesis_update = (
            bool(turn.get("_provider_control_hypothesis_updates"))
            or no_tool_contract_repair
        ) and not bool(update.budget.get("settlement_mode"))
        if no_tool_contract_repair and hypothesis_updates:
            valid_hypotheses: list[Any] = []
            ignored_hypotheses: list[int] = []
            for index, row in enumerate(hypothesis_updates):
                if not isinstance(row, Mapping):
                    ignored_hypotheses.append(index)
                    continue
                has_identity = all(
                    str(
                        row.get(key)
                        or row.get("class" if key == "claim_class" else key)
                        or ""
                    ).strip()
                    for key in ("id", "claim", "claim_class", "target")
                )
                if has_identity:
                    valid_hypotheses.append(row)
                else:
                    ignored_hypotheses.append(index)
            hypothesis_updates = valid_hypotheses
            if ignored_hypotheses:
                update.memory.append(
                    {
                        "kind": "record_state_invalid_hypotheses_ignored",
                        "indices": ignored_hypotheses,
                    }
                )
        structured_coverage_present = bool(
            turn.get("applicability_records")
            or surface_review_updates
            or deferred_coverage_updates
            or input_unit_updates
            or surface_endpoint_updates
                or target_resource_updates
                or target_relation_updates
                or target_flow_updates
        )
        memory_text = " ".join(
            str(
                row.get("summary")
                or row.get("content")
                or row.get("note")
                or row.get("value")
                or ""
            )
            for row in memory_updates
            if isinstance(row, Mapping)
        ).casefold()
        if memory_text and not structured_coverage_present and any(
            marker in memory_text
            for marker in (
                "narrowed",
                "not applicable",
                "no server-side sink",
                "did not execute",
                "blocked inline",
                "not reflected",
            )
        ):
            raise ValueError(
                "negative_mechanism_disposition_requires_applicability_records"
            )
        non_coverage_fields = tuple(
            key
            for key, value in (
                ("tool_calls", turn.get("tool_calls")),
                ("claim_submissions", turn.get("claim_submissions")),
                ("hypothesis_updates", hypothesis_updates),
                ("obligation_updates", obligation_updates),
            )
            if value
            and not (
                key == "hypothesis_updates"
                and allow_provider_hypothesis_update
            )
        )
        has_coverage = any(
            (
                memory_updates,
                source_usage_updates,
                input_unit_updates,
                surface_endpoint_updates,
                    target_resource_updates,
                    target_relation_updates,
                    target_flow_updates,
                surface_review_updates,
                deferred_coverage_updates,
                turn.get("applicability_records"),
            )
        ) or (allow_provider_hypothesis_update and bool(hypothesis_updates))
        if not has_coverage:
            raise ValueError("record_state requires at least one coverage record")
        if non_coverage_fields:
            # The model may echo planned actions alongside valid typed coverage.
            # None of those fields can execute in record_state; persist the
            # legitimate coverage and make the ignored intent auditable instead
            # of failing the whole session and re-asking the same contract.
            # A provider hypothesis update is different because it changes typed
            # state and opens proof work, so the explicit provider path retains it.
            update.memory.append(
                {
                    "kind": "record_state_non_coverage_fields_ignored",
                    "fields": list(non_coverage_fields),
                    "turn_index": update.turn_index,
                }
            )
            turn = {
                key: value
                for key, value in turn.items()
                if key
                not in {
                    "tool_calls",
                    "claim_submissions",
                    "obligation_updates",
                }
            }
            obligation_updates = []
            update.memory.append(
                {
                    "kind": "record_state_noncoverage_fields_ignored",
                    "fields": list(non_coverage_fields),
                }
            )
    raw_applicability_for_gate = turn.get("applicability_records")
    if isinstance(raw_applicability_for_gate, list):
        raw_applicability_for_gate = [
            _complete_applicability_identity(state, row)
            if isinstance(row, Mapping)
            else row
            for row in raw_applicability_for_gate
        ]
        turn = {**turn, "applicability_records": raw_applicability_for_gate}
    if any(
        len(rows) > _MAX_UPDATES_PER_TURN
        for rows in (
            hypothesis_updates,
            obligation_updates,
            memory_updates,
            source_usage_updates,
            input_unit_updates,
            surface_endpoint_updates,
            surface_review_updates,
            deferred_coverage_updates,
        )
    ):
        raise ValueError("too_many_state_updates_in_one_turn")
    raw_applicability_updates = turn.get("applicability_records")
    applicability_update_count = (
        len(raw_applicability_updates)
        if isinstance(raw_applicability_updates, list)
        else 0
    )
    applicability_omitted = max(
        0, applicability_update_count - _MAX_COVERAGE_RECORDS_PER_TURN
    )
    surface_review_omitted = max(
        0, len(surface_review_updates) - _MAX_COVERAGE_RECORDS_PER_TURN
    )
    if applicability_omitted or surface_review_omitted:
        update.memory.append(
            {
                "kind": "coverage_record_batch_truncated",
                "applicability_kept": min(
                    applicability_update_count, _MAX_COVERAGE_RECORDS_PER_TURN
                ),
                "applicability_omitted": applicability_omitted,
                "surface_review_kept": min(
                    len(surface_review_updates), _MAX_COVERAGE_RECORDS_PER_TURN
                ),
                "surface_review_omitted": surface_review_omitted,
                "instruction": "Continue with the next frontier batch.",
            }
        )
    for index, row in enumerate(hypothesis_updates):
        if not isinstance(row, Mapping):
            raise ValueError(
                f"hypothesis_update_must_be_object:{index}"
            )
        proposed_id = str(row.get("id") or "").strip()
        existing_index = next(
            (
                item_index
                for item_index, item in enumerate(update.hypotheses)
                if proposed_id
                and str(item.get("id") or "").strip() == proposed_id
            ),
            None,
        )
        existing = (
            update.hypotheses[existing_index]
            if existing_index is not None
            else {}
        )
        if str(existing.get("status") or "").strip().lower() in {
            "accepted",
            "refuted",
            "inconclusive",
            "not_attempted",
            "closed",
        }:
            # Judge-owned terminal hypotheses are immutable identities. A
            # narrower or different proposition needs a new hypothesis id; an
            # in-place status rewrite resurrects terminal work in context and
            # coverage projections while the obligation remains judged.
            raise ValueError(
                "terminal_hypothesis_cannot_be_mutated:"
                f"{index}:{str(existing.get('id') or proposed_id).strip()}"
            )
        normalized = _normalize_hypothesis_update(
            existing,
            row,
            index=index,
            objective_scope=update.objective_scope,
        )
        normalized["last_updated_turn_index"] = update.turn_index
        proposed_id = str(normalized.get("id") or "").strip()
        if existing_index is None:
            identity = _hypothesis_semantic_identity(normalized)
            if identity is not None:
                identity_index = next(
                    (
                        item_index
                        for item_index, item in enumerate(update.hypotheses)
                        if _hypothesis_semantic_identity(item) == identity
                    ),
                    None,
                )
                if identity_index is not None:
                    identity_row = update.hypotheses[identity_index]
                    if str(identity_row.get("status") or "").strip().lower() not in {
                        "accepted",
                        "refuted",
                        "inconclusive",
                        "not_attempted",
                        "closed",
                    }:
                        existing_index = identity_index
            if existing_index is not None:
                primary = update.hypotheses[existing_index]
                primary_id = str(primary.get("id") or "").strip()
                normalized = _normalize_hypothesis_update(
                    primary,
                    row,
                    index=index,
                    objective_scope=update.objective_scope,
                )
                normalized["id"] = primary_id
                normalized["last_updated_turn_index"] = update.turn_index
                aliases = list(
                    dict.fromkeys(
                        (
                            *_string_values(
                                primary.get("source_hypothesis_aliases")
                                or primary.get("aliases")
                            ),
                            *(
                                [proposed_id]
                                if proposed_id and proposed_id != primary_id
                                else []
                            ),
                        )
                    )
                )
                if aliases:
                    normalized["source_hypothesis_aliases"] = aliases
                update.memory.append(
                    {
                        "kind": "hypothesis_alias_merged",
                        "source_id": proposed_id,
                        "canonical_id": primary_id,
                    }
                )
        if existing_index is None:
            update.hypotheses.append(normalized)
        else:
            update.hypotheses[existing_index] = normalized
    ensure_hypothesis_obligations(update)
    for index, row in enumerate(source_usage_updates):
        if not isinstance(row, Mapping):
            raise ValueError(f"source_usage_entry_must_be_object:{index}")
        raw_sources = [
            str(item).strip().lower()
            for item in (
                row.get("sources")
                if isinstance(row.get("sources"), (list, tuple))
                else [row.get("source")]
            )
            if str(item).strip()
        ]
        no_source_sentinel = any(
            item.replace("-", "_").replace(" ", "_")
            in {"none", "null", "no_source", "not_applicable", "n_a"}
            for item in raw_sources
        )
        raw_sources = [
            item
            for item in raw_sources
            if item.replace("-", "_").replace(" ", "_")
            not in {"none", "null", "no_source", "not_applicable", "n_a"}
        ]
        sources: list[str] = []
        source_refs: list[str] = []
        unobserved_source_refs: list[str] = []
        loaded_skill_names = {
            str(name or "").strip().lower()
            for name in update.loaded_skills
            if str(name or "").strip()
        }
        observed_skill_names = set(loaded_skill_names)
        observed_skill_names.update(
            str(name or "").strip().lower()
            for name in update.observed_skill_names
            if str(name or "").strip()
        )
        observed_skill_names.update(
            str(row.get("name") or "").strip().lower()
            for row in update.source_shortlist
            if isinstance(row, Mapping) and str(row.get("name") or "").strip()
        )
        target_state = (
            update.target_state
            if isinstance(update.target_state, Mapping)
            else {}
        )
        knowledge_refs = {
            str(value or "").strip().lower()
            for hint in target_state.get("knowledge_hints") or ()
            if isinstance(hint, Mapping)
            for value in (hint.get("source_id"), hint.get("chunk_id"))
            if str(value or "").strip()
        }
        unknown_sources: list[str] = []
        for item in raw_sources:
            source_kind = item if item in _SOURCE_KINDS else item.split(":", 1)[0]
            if source_kind not in _SOURCE_KINDS:
                if item in observed_skill_names:
                    source_kind = "skill"
                    item = f"skill:{item}"
                elif item in knowledge_refs:
                    source_kind = "knowledge"
                    item = f"knowledge:{item}"
                else:
                    if item not in unknown_sources:
                        unknown_sources.append(item)
                    continue
            if source_kind in _SOURCE_KINDS:
                if source_kind not in sources:
                    sources.append(source_kind)
                if item != source_kind and item not in source_refs:
                    if source_kind == "skill":
                        skill_name = item.split(":", 1)[1].strip().lower()
                        if skill_name not in observed_skill_names:
                            if item not in unobserved_source_refs:
                                unobserved_source_refs.append(item)
                            continue
                    source_refs.append(item)
        unknown = unknown_sources
        known_sources = [item for item in sources if item in _SOURCE_KINDS]
        observed_sources = set(update.source_tools_used)
        # Context-planner material is observed provenance even when the model
        # did not need a second search call. It remains distinguishable from a
        # real search in capability_attribution.
        if target_state.get("knowledge_hints"):
            observed_sources.add("knowledge")
        if observed_skill_names:
            observed_sources.add("skill")
        if any(
            isinstance(row, Mapping)
            and str(row.get("loaded_by") or "").strip().lower() == "context_planner"
            for row in update.loaded_skills.values()
        ):
            observed_sources.add("skill")
        unobserved = [
            item for item in known_sources if item not in observed_sources
        ]
        # A source is a provenance claim, not a synonym for model intuition.
        # Keep only kinds backed by an actual skill/knowledge/history/MCP call;
        # otherwise the dashboard reports equipment use that never happened.
        known_sources = [
            item for item in known_sources if item in observed_sources
        ]
        no_source_reason = str(row.get("no_source_reason") or "").strip()
        if no_source_sentinel and not no_source_reason and not sources:
            no_source_reason = "model_declared_no_source"
        if unknown and not no_source_reason:
            no_source_reason = (
                "ignored_unknown_source_kinds:"
                + ",".join(sorted(set(unknown)))
            )
        if unobserved and not no_source_reason:
            no_source_reason = (
                "ignored_unobserved_source_kinds:"
                + ",".join(sorted(set(unobserved)))
            )
        if unobserved_source_refs:
            ref_reason = (
                "unobserved_source_refs:"
                + ",".join(sorted(set(unobserved_source_refs)))
            )
            no_source_reason = (
                f"{no_source_reason};{ref_reason}" if no_source_reason else ref_reason
            )
        claim_id = _bounded_text(
                str(
                    row.get("claim_id")
                    or row.get("channel_id")
                    or row.get("finding_id")
                    or ""
                ),
                limit=240,
            )
        requested_scope = str(row.get("scope") or "").strip().lower()
        scope = (
            "session"
            if requested_scope == "session"
            or claim_id.lower() in {"session", "target", "run", "*"}
            else "claim"
        )
        normalized = {
            "claim_id": "session" if scope == "session" else claim_id,
            "scope": scope,
            "class": _bounded_text(
                str(row.get("class") or row.get("category") or ""),
                limit=80,
            ),
            "sources": list(dict.fromkeys(known_sources)),
            "source_refs": list(dict.fromkeys(source_refs)),
            "query": _bounded_text(
                str(row.get("query") or row.get("lookup") or ""),
                limit=240,
            ),
            "outcome": _bounded_text(
                str(row.get("outcome") or row.get("result") or ""),
                limit=320,
            ),
            "no_source_reason": _bounded_text(
                no_source_reason,
                limit=320,
            ),
            "decided_by": "model",
            "turn_index": update.turn_index,
        }
        if any(normalized[key] for key in ("claim_id", "sources", "no_source_reason")):
            update.source_usage.append(normalized)
    # Attribution is durable evidence, not a turn journal.  R76 repeated the
    # same session/skill attribution on almost every late turn, growing both the
    # typed tail and event projections.  Collapse rows with the same provenance
    # identity and retain the latest useful explanation; raw turns remain in the
    # audit event stream.
    merged_source_usage: dict[str, dict[str, Any]] = {}
    for row in update.source_usage:
        if not isinstance(row, Mapping):
            continue
        identity = json.dumps(
            {
                "claim_id": str(row.get("claim_id") or ""),
                "scope": str(row.get("scope") or "claim"),
                "class": str(row.get("class") or ""),
                "sources": _string_values(row.get("sources")),
                "source_refs": _string_values(row.get("source_refs")),
                "no_source_reason": str(row.get("no_source_reason") or ""),
                "decided_by": str(row.get("decided_by") or ""),
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        normalized_row = dict(row)
        existing_row = merged_source_usage.get(identity)
        if existing_row is not None:
            for key in ("query", "outcome"):
                value = str(normalized_row.get(key) or "").strip()
                if value:
                    existing_row[key] = value
            existing_row["turn_index"] = max(
                _non_negative_int(existing_row.get("turn_index")),
                _non_negative_int(normalized_row.get("turn_index")),
            )
            continue
        merged_source_usage[identity] = normalized_row
    update.source_usage = list(merged_source_usage.values())[-_MAX_SOURCE_USAGE_ROWS:]
    model_session_attribution = any(
        isinstance(row, Mapping)
        and str(row.get("scope") or "claim").strip().lower() == "session"
        and str(row.get("decided_by") or "model").strip().lower() == "model"
        and (
            _string_values(row.get("sources"))
            or str(row.get("no_source_reason") or "").strip()
        )
        for row in update.source_usage
    )
    if model_session_attribution:
        update.budget["source_usage_gap_count"] = 0
        update.budget.pop("source_usage_session_gap_recorded", None)
        for row in update.source_usage:
            if (
                isinstance(row, dict)
                and str(row.get("decided_by") or "").strip().lower() == "platform"
            ):
                row["resolved_by"] = "model_session_attribution"
                row["resolved_turn_index"] = update.turn_index
    for row in obligation_updates:
        if not isinstance(row, dict):
            continue
        obligation_id = str(row.get("id") or row.get("obligation_id") or "").strip()
        if obligation_id:
            existing = update.obligations.get(obligation_id, {})
            current_status = str(existing.get("status") or "").strip().lower()
            proposed_status = str(row.get("status") or "").strip().lower()
            retrying_needs_evidence = (
                current_status == "needs_evidence"
                and bool(existing.get("retry_open"))
            )
            if (
                current_status in _JUDGE_ONLY_OBLIGATION_STATUSES
                and not retrying_needs_evidence
            ):
                raise ValueError(
                    f"obligation_terminal_state_is_judge_owned:{obligation_id}"
                )
            if (
                proposed_status in _JUDGE_ONLY_OBLIGATION_STATUSES
                or proposed_status not in _MODEL_OBLIGATION_STATUSES
            ):
                raise ValueError(
                    f"obligation_status_requires_judge:{obligation_id}:{proposed_status or '<empty>'}"
                )
            if (
                proposed_status == "ready_for_claim"
                and not _string_values(
                    existing.get("evidence_refs") or row.get("evidence_refs")
                )
            ):
                raise ValueError(
                    f"ready_for_claim_requires_bound_evidence:{obligation_id}"
                )
            update.obligations[obligation_id] = {
                **existing,
                **dict(row),
                **(
                    {"retry_open": False}
                    if retrying_needs_evidence
                    else {}
                ),
            }
    for row in memory_updates:
        if isinstance(row, Mapping):
            _merge_memory_update(update, row)
    # Discovery is bookkeeping, not a vulnerability verdict.  A tool result can
    # already carry this inventory deterministically; the model may add
    # structured surfaces it inferred from JS, API schemas or prose that the
    # parser cannot see.  Both producers land in the same durable set.
    _merge_input_points(update, input_unit_updates, target=update.target)
    _merge_discovered_endpoints(update, surface_endpoint_updates, target=update.target)
    _merge_target_resource_updates(update, target_resource_updates)
    _merge_target_relation_updates(update, target_relation_updates)
    _merge_target_flow_updates(update, target_flow_updates)
    if surface_review_updates:
        reviews = {
            (
                _canonical_endpoint(row.get("endpoint")),
                str(row.get("method") or "GET").strip().upper(),
            ): dict(row)
            for row in update.surface_review_records
            if isinstance(row, Mapping) and _canonical_endpoint(row.get("endpoint"))
        }
        rejected_reviews: list[dict[str, Any]] = []
        rejected_error = ""
        accepted_review = False
        for index, raw in enumerate(surface_review_updates[:_MAX_COVERAGE_RECORDS_PER_TURN]):
            if not isinstance(raw, Mapping):
                continue
            endpoint = _canonical_endpoint(
                raw.get("endpoint")
                or raw.get("target")
                or raw.get("url")
                or raw.get("resource")
            )
            method = str(raw.get("method") or "GET").strip().upper()
            disposition = str(raw.get("disposition") or "").strip().lower()
            disposition = _SURFACE_REVIEW_DISPOSITION_ALIASES.get(
                disposition,
                disposition,
            )
            basis = list(
                dict.fromkeys(
                    (
                        *_string_values(raw.get("basis")),
                        *_string_values(raw.get("observations")),
                        *_string_values(raw.get("observation")),
                        *_string_values(raw.get("notes")),
                    )
                )
            )
            evidence_refs = list(
                dict.fromkeys(
                    (
                        *_string_values(raw.get("evidence_refs")),
                        *_string_values(raw.get("evidence_ref")),
                        *(
                            item
                            for item in basis
                            if str(item).startswith(
                                ("ev_", "ev-", "evidence_", "evidence-")
                            )
                        ),
                    )
                )
            )
            reason = str(
                raw.get("reason")
                or raw.get("note")
                or raw.get("explanation")
                or ""
            ).strip()
            if disposition not in _SURFACE_REVIEW_DISPOSITIONS:
                rejected_reviews.append(
                    {"index": index, "error": f"disposition:{disposition or '<empty>'}"}
                )
                rejected_error = rejected_error or (
                    "surface_review_disposition_invalid:"
                    f"{index}:{disposition or '<empty>'}"
                )
                continue
            if not endpoint or not basis or not reason:
                rejected_reviews.append(
                    {
                        "index": index,
                        "error": "incomplete",
                        "endpoint": bool(endpoint),
                        "basis": bool(basis),
                        "reason": bool(reason),
                    }
                )
                rejected_error = rejected_error or (
                    "surface_review_record_incomplete:"
                    f"{index}:endpoint={bool(endpoint)}:"
                    f"basis={bool(basis)}:reason={bool(reason)}"
                )
                continue
            if disposition == "tested" and not evidence_refs:
                rejected_reviews.append(
                    {"index": index, "error": "tested_without_evidence_refs"}
                )
                rejected_error = rejected_error or (
                    "surface_review_tested_requires_evidence_refs:"
                    f"{index}:{endpoint}"
                )
                continue
            prior_review = reviews.get((endpoint, method))
            prior_disposition = (
                str(prior_review.get("disposition") or "").strip().lower()
                if isinstance(prior_review, Mapping)
                else ""
            )
            if (
                prior_disposition in _TERMINAL_SURFACE_REVIEW_DISPOSITIONS
                and disposition != prior_disposition
                and disposition != "tested"
            ):
                update.memory.append(
                    {
                        "kind": "surface_review_terminal_preserved",
                        "index": index,
                        "endpoint": endpoint,
                        "method": method,
                        "canonical_disposition": prior_disposition,
                        "discarded_disposition": disposition,
                        "turn_index": update.turn_index,
                    }
                )
                accepted_review = True
                continue
            reviews[(endpoint, method)] = {
                "endpoint": endpoint,
                "method": method,
                "disposition": disposition,
                "basis": basis,
                "evidence_refs": evidence_refs,
                "reason": reason,
                "decided_by": "model",
            }
            accepted_review = True
        if rejected_reviews:
            update.memory.append(
                {
                    "kind": "surface_review_rows_rejected",
                    "rows": rejected_reviews[:10],
                    "accepted_count": int(accepted_review),
                    "turn_index": update.turn_index,
                }
            )
            has_other_typed_coverage = bool(
                input_unit_updates
                or surface_endpoint_updates
                or target_resource_updates
                or target_relation_updates
                or target_flow_updates
                or raw_applicability_for_gate
                or hypothesis_updates
            )
            if not accepted_review and not has_other_typed_coverage:
                raise ValueError(rejected_error)
        update.surface_review_records = list(reviews.values())[-_MAX_DISCOVERED_ENDPOINTS:]
    raw_applicability = turn.get("applicability_records")
    if isinstance(raw_applicability, list):
        merged = {
            (
                str(row.get("endpoint") or ""),
                str(row.get("method") or "GET").upper(),
                str(row.get("location") or "").strip().lower(),
                str(row.get("name") or ""),
            ): dict(row)
            for row in update.applicability_records
            if isinstance(row, dict)
        }
        for raw in raw_applicability[:_MAX_COVERAGE_RECORDS_PER_TURN]:
            if not isinstance(raw, Mapping):
                continue
            normalized_raw = dict(raw)
            endpoint = str(normalized_raw.get("endpoint") or "").strip()
            classes = _string_values(
                normalized_raw.get("classes")
                or normalized_raw.get("class")
            )
            name = str(normalized_raw.get("name") or "").strip()
            location = str(normalized_raw.get("location") or "").strip().lower()
            identity_classes = classes or _string_values(
                normalized_raw.get("narrowed")
                or normalized_raw.get("narrowed_classes")
            )
            if endpoint and (
                not name
                or not location
                or (location == "resource" and not is_valid_input_name(name))
            ):
                # Resource-level dispositions legitimately have no form field.
                # Use a stable resource subject instead of forcing the model to
                # invent an input name.
                if (
                    location in {"", "resource"}
                    and not is_valid_input_name(name)
                ):
                    name = ""
                name = name or (
                    canonical_class_name(identity_classes[0])
                    if identity_classes
                    else "resource"
                )
                location = location or "resource"
                normalized_raw["name"] = name
                normalized_raw["location"] = location
            if not endpoint:
                update.memory.append(
                    {
                        "kind": "applicability_record_skipped",
                        "reason": "missing_endpoint",
                        "turn_index": update.turn_index,
                    }
                )
                continue
            if not is_valid_input_name(name):
                # A mechanism/resource disposition is not a form field. When
                # the model supplied a class family but wrote a human sentence
                # as the subject, bind it to a stable resource identity rather
                # than failing the whole state batch.
                if classes:
                    name = canonical_class_name(classes[0]) or "resource"
                    location = "resource"
                    normalized_raw["name"] = name
                    normalized_raw["location"] = location
                else:
                    raise ValueError(
                        "applicability_record_invalid_name:"
                        f"endpoint={endpoint!r}:name={name[:120]!r}"
                    )
            narrowed_values = _string_values(
                raw.get("narrowed") or raw.get("narrowed_classes")
            )
            invalid_narrowed = [
                value
                for value in narrowed_values
                if value.strip().lower()
                in {"true", "false", "yes", "no", "n/a", "na", "none", "null"}
            ]
            if invalid_narrowed:
                raise ValueError(
                    "applicability_narrowed_must_list_class_codes:"
                    + ",".join(invalid_narrowed)
                )
            basis_values = _string_values(raw.get("basis"))
            reason_value = str(raw.get("reason") or "").strip()
            if identity_classes and (not basis_values or not reason_value):
                raise ValueError(
                    "applicability_judgement_requires_evidence_and_reason:"
                    f"endpoint={endpoint!r}:name={name[:120]!r}:"
                    f"basis={bool(basis_values)}:reason={bool(reason_value)}"
                )
            key = _input_unit_key(normalized_raw)
            if not all(key):
                raise ValueError(
                    "applicability_record_invalid_key:"
                    f"endpoint={str(normalized_raw.get('endpoint') or '')!r}:"
                    f"location={str(normalized_raw.get('location') or '')!r}:"
                    f"name={str(normalized_raw.get('name') or '')!r}"
                )
            row = {
                "endpoint": key[0],
                "method": key[1],
                "location": key[2],
                "name": key[3],
                "classes": classes,
                "basis": basis_values,
                "narrowed": narrowed_values,
                "reason": reason_value,
                "decided_by": "model",
            }
            merged[
                (
                    row["endpoint"],
                    row["method"],
                    row["location"],
                    row["name"],
                )
            ] = row
        update.applicability_records = list(merged.values())[
            -_MAX_APPLICABILITY_RECORDS:
        ]
    if deferred_coverage_updates:
        _record_explicit_deferrals(
            update,
            deferred_coverage_updates[:_MAX_UPDATES_PER_TURN],
        )
    _synchronize_coverage_guidance(update)
    if decision == "record_state":
        settlement = settlement_reading(update)
        objective_contract_progress = bool(
            not state.objective_contract and update.objective_contract
        )
        proof_review_progress = (
            update.proof_reviews != state.proof_reviews
            or update.proof_review_history != state.proof_review_history
        )
        no_ledger_progress = (
            _coverage_ledger_signature(update) == coverage_ledger_before
            and _remaining_coverage_gap_count(update) >= coverage_gap_count_before
            and _typed_work_ledger_signature(update) == typed_work_ledger_before
        )
        auto_finish = (
            bool(settlement["safe_to_finish"])
            if bool(update.objective_scope.get("benchmark_mode"))
            else bool(settlement["complete"])
        )
        if auto_finish:
            # The model asked to persist coverage on an already-clean frontier.
            # That is success, not a contract failure.  Repeating record_state
            # was the root cause of r61's budget-exhausted finish.
            update.loop_condition = FINISH
            update.budget["settlement_auto_finish_reason"] = (
                "canonical_frontier_clean_after_record_state"
            )
            update.memory.append(
                {
                    "kind": "settlement_auto_finish",
                    "reason": "record_state_requested_after_all_frontiers_closed",
                    "turn_index": update.turn_index,
                }
            )
        elif no_ledger_progress and not (
            objective_contract_progress or proof_review_progress
        ):
            raise ValueError("record_state_no_progress")
    ready_obligations = [
        obligation_id
        for obligation_id, row in update.obligations.items()
        if isinstance(row, Mapping)
        and str(row.get("status") or "").strip().lower() == "ready_for_claim"
    ]
    if decision == "execute_tools":
        raw_calls = list(turn.get("tool_calls") or ())
        deduplicated_calls: list[Any] = []
        seen_batch_action_keys: dict[str, int] = {}
        suppressed_duplicate_calls: list[dict[str, Any]] = []
        for index, call in enumerate(raw_calls):
            if not isinstance(call, Mapping):
                deduplicated_calls.append(call)
                continue
            tool_id = str(call.get("tool_id") or call.get("name") or "")
            arguments = (
                call.get("arguments")
                or call.get("parameters")
                or call.get("input")
                or {}
            )
            action_key = host_tool_reuse_key(tool_id, arguments)
            first_index = seen_batch_action_keys.get(action_key)
            if first_index is not None:
                suppressed_duplicate_calls.append(
                    {
                        "tool_id": tool_id,
                        "duplicate_index": index,
                        "kept_index": first_index,
                    }
                )
                continue
            seen_batch_action_keys[action_key] = index
            deduplicated_calls.append(dict(call))
        if suppressed_duplicate_calls:
            # Two identical calls in one provider response cannot observe
            # different target state between executions. Keeping both only
            # inflated calls, transcript size and the duplicate-call score.
            # Calls with different arguments remain distinct; a later turn can
            # still request an explicit fresh observation when state changed.
            update.memory.append(
                {
                    "kind": "duplicate_tool_calls_suppressed",
                    "suppressed": suppressed_duplicate_calls[:12],
                    "suppressed_count": len(suppressed_duplicate_calls),
                    "original_call_count": len(raw_calls),
                    "executed_call_count": len(deduplicated_calls),
                    "turn_index": update.turn_index,
                }
            )
            raw_calls = deduplicated_calls
        turn = {**turn, "tool_calls": raw_calls}
        action_keys = [
            _tool_action_identity_key(
                str(call.get("tool_id") or call.get("name") or ""),
                call.get("arguments")
                or call.get("parameters")
                or call.get("input")
                or {},
            )
            for call in raw_calls
            if isinstance(call, Mapping)
        ]
        action_signature = hashlib.sha256(
            "|".join(action_keys).encode("utf-8")
        ).hexdigest()
        refresh_requested = any(
            isinstance(
                call.get("arguments")
                or call.get("parameters")
                or call.get("input"),
                Mapping,
            )
            and bool(
                (
                    call.get("arguments")
                    or call.get("parameters")
                    or call.get("input")
                ).get("intentional_refresh")
            )
            for call in raw_calls
            if isinstance(call, Mapping)
        )
        ledger_fingerprint = hashlib.sha256(
            (
                _coverage_ledger_signature(update)
                + "|"
                + _typed_work_ledger_signature(update)
            ).encode("utf-8")
        ).hexdigest()
        repeated = (
            not refresh_requested
            and str(state.budget.get("agent_action_signature") or "")
            == action_signature
            and str(state.budget.get("agent_action_ledger_fingerprint") or "")
            == ledger_fingerprint
        )
        consecutive = (
            _non_negative_int(
                state.budget.get("agent_action_stall_count")
            )
            + 1
            if repeated
            else 1
        )
        successful_prior_keys: set[str] = set()
        for result in state.recent_results:
            if not isinstance(result, Mapping):
                continue
            if str(result.get("status") or "").strip().lower() not in {
                "success",
                "completed",
                "ok",
                "reused_prior_result",
            }:
                continue
            prior_tool_id = str(result.get("tool_id") or "")
            if not prior_tool_id:
                continue
            prior_arguments = (
                result.get("request_arguments")
                or result.get("arguments")
                or {}
            )
            successful_prior_keys.add(
                _tool_action_identity_key(prior_tool_id, prior_arguments)
            )
            fingerprint = str(result.get("argument_fingerprint") or "").strip()
            if fingerprint:
                successful_prior_keys.add(fingerprint)
        read_receipts = state.budget.get("read_receipts")
        receipt_items = (
            read_receipts.get("items")
            if isinstance(read_receipts, Mapping)
            else {}
        )
        receipt_items = (
            receipt_items if isinstance(receipt_items, Mapping) else {}
        )
        for key, receipt in receipt_items.items():
            if not isinstance(receipt, Mapping):
                continue
            if str(receipt.get("status") or "").strip().lower() not in {
                "success",
                "completed",
                "ok",
                "reused_prior_result",
            }:
                continue
            successful_prior_keys.add(str(key))
            successful_prior_keys.add(
                _tool_action_identity_key(
                    str(receipt.get("tool_id") or ""),
                    receipt.get("request_arguments") or {},
                )
            )
        same_action_already_succeeded = bool(action_keys) and all(
            key in successful_prior_keys for key in action_keys
        )
        failed_action_replay = False
        failed_repair_facts: dict[str, Any] = {}
        repair_ledger = state.budget.get("tool_repair_facts")
        repair_ledger = repair_ledger if isinstance(repair_ledger, Mapping) else {}
        current_failure_keys = [
            _tool_failure_action_key(
                str(call.get("tool_id") or call.get("name") or ""),
                call.get("arguments")
                or call.get("parameters")
                or call.get("input")
                or {},
            )
            for call in raw_calls
            if isinstance(call, Mapping)
        ]
        matching_repair_entries = [
            repair_ledger[key]
            for key in current_failure_keys
            if isinstance(repair_ledger.get(key), Mapping)
        ]
        if matching_repair_entries and not refresh_requested:
            failed_action_replay = True
            prior_repair = matching_repair_entries[-1].get("repair_facts")
            if isinstance(prior_repair, Mapping):
                failed_repair_facts = dict(prior_repair)
        matching_prior_results = [
            result
            for result in state.recent_results
            if isinstance(result, Mapping)
            and str(result.get("status") or "").strip().lower()
            in {"success", "completed", "ok", "reused_prior_result"}
            and (
                str(result.get("argument_fingerprint") or "").strip()
                or _tool_action_identity_key(
                    str(result.get("tool_id") or ""),
                    result.get("request_arguments")
                    or result.get("arguments")
                    or {},
                )
            )
            in action_keys
        ]
        matching_prior_results.extend(
            {
                "tool_id": str(receipt.get("tool_id") or ""),
                "status": str(receipt.get("status") or "success"),
                "turn_index": _non_negative_int(receipt.get("turn_index")),
                "request_arguments": receipt.get("request_arguments") or {},
            }
            for key, receipt in receipt_items.items()
            if str(key) in action_keys and isinstance(receipt, Mapping)
        )
        current_read_arguments = next(
            (
                call.get("arguments")
                or call.get("parameters")
                or call.get("input")
                or {}
                for call in raw_calls
                if isinstance(call, Mapping)
                and str(call.get("tool_id") or call.get("name") or "")
                == "curl_http_probe"
            ),
            {},
        )
        state_changed_since_prior_read = any(
            isinstance(result, Mapping)
            and _state_change_is_relevant_to_read(current_read_arguments, result)
            and _non_negative_int(result.get("turn_index"))
            > max(
                (
                    _non_negative_int(row.get("turn_index"))
                    for row in matching_prior_results
                ),
                default=0,
            )
            for result in state.recent_results
        )
        if (
            matching_prior_results
            and state_changed_since_prior_read
            and not refresh_requested
        ):
            refreshable_tools = {
                "curl_http_probe",
                "browser_verify",
                "sqlmap_safe_probe",
            }
            for call in raw_calls:
                if not isinstance(call, Mapping):
                    continue
                tool_id = str(call.get("tool_id") or call.get("name") or "")
                if tool_id not in refreshable_tools:
                    continue
                arguments = (
                    call.get("arguments")
                    or call.get("parameters")
                    or call.get("input")
                    or {}
                )
                if not isinstance(arguments, dict):
                    continue
                action_key = _tool_action_identity_key(tool_id, arguments)
                if action_key not in successful_prior_keys:
                    continue
                call["arguments"] = {
                    **arguments,
                    "fresh_observation": True,
                    "reuse_policy": "refresh",
                }
        cross_turn_suppressed: list[dict[str, Any]] = []
        cross_turn_kept: list[Any] = []
        for call in raw_calls:
            if not isinstance(call, Mapping):
                cross_turn_kept.append(call)
                continue
            tool_id = str(call.get("tool_id") or call.get("name") or "")
            arguments = call.get("arguments") or call.get("parameters") or call.get("input") or {}
            action_key = _tool_action_identity_key(tool_id, arguments)
            if action_key in successful_prior_keys:
                cross_turn_suppressed.append({"call_id": str(call.get("call_id") or ""), "tool_id": tool_id, "action_key": action_key})
            else:
                cross_turn_kept.append(call)
        cross_turn_all_suppressed = bool(cross_turn_suppressed) and not cross_turn_kept
        if cross_turn_suppressed:
            raw_calls = cross_turn_kept
            turn = {**turn, "tool_calls": raw_calls}
            action_keys = [_tool_action_identity_key(str(call.get("tool_id") or call.get("name") or ""), call.get("arguments") or call.get("parameters") or call.get("input") or {}) for call in raw_calls if isinstance(call, Mapping)]
            action_signature = hashlib.sha256("|".join(action_keys).encode("utf-8")).hexdigest()
            update.budget["cross_turn_duplicate_action_suppressed_count"] = _non_negative_int(update.budget.get("cross_turn_duplicate_action_suppressed_count")) + len(cross_turn_suppressed)
            update.memory.append({"kind": "cross_turn_successful_actions_suppressed", "suppressed": cross_turn_suppressed[:12], "suppressed_count": len(cross_turn_suppressed), "executed_call_count": len(action_keys), "turn_index": update.turn_index})
        matching_prior_results = [
            row
            for row in matching_prior_results
            if (
                str(row.get("argument_fingerprint") or "").strip()
                or _tool_action_identity_key(
                    str(row.get("tool_id") or ""),
                    row.get("request_arguments") or row.get("arguments") or {},
                )
            )
            in action_keys
        ]
        stale_successful_replay = cross_turn_all_suppressed or bool(
            matching_prior_results
            and not refresh_requested
            and not state_changed_since_prior_read
        )
        stall_limit = (
            1
            if stale_successful_replay or failed_action_replay
            else 2
            if (
                ready_obligations
                and not bool(update.budget.get("claim_repair_active"))
            )
            or same_action_already_succeeded
            else 3
        )
        if consecutive >= stall_limit:
            marker = (
                "previously_failed_action_requires_change"
                if failed_action_replay
                else "previously_successful_action_requires_refresh"
                if stale_successful_replay
                else (
                    "ready_obligation_action_stalled"
                    if stall_limit == 2
                    else "agent_action_stalled_no_progress"
                )
            )
            update.budget["agent_action_stall_count"] = consecutive
            update.budget["decision_loop_breaker_count"] = (
                _non_negative_int(update.budget.get("decision_loop_breaker_count"))
                + 1
            )
            update.loop_condition = ""
            update.pending_tool_calls = []
            update.last_decision = {
                "schema_version": "netsec.host_model_decision/1",
                "decision": "execute_tools",
                "decided_by": "model",
                "phase_label": update.phase_label,
                "turn_index": update.turn_index,
                "reason": "Blocked before execution by the no-progress action breaker.",
                "tool_ids": [],
                "hypothesis_ids": [],
                "hypothesis_update_count": 0,
                "claim_obligation_ids": [],
            }
            update.memory.append(
                {
                    "kind": "model_action_loop_blocked",
                    "signature": action_signature,
                    "repeat_count": consecutive,
                    "ready_obligation_ids": ready_obligations[:8],
                    "turn_index": update.turn_index,
                    "instruction": marker,
                }
            )
            prompt_metrics = turn.get("_host_target_prompt_metrics")
            if isinstance(prompt_metrics, Mapping):
                _record_context_metric(update, prompt_metrics)
            model_usage = (
                turn.get("_host_target_model_usage")
                or turn.get("usage")
            )
            if isinstance(model_usage, Mapping):
                update.model_usage = _merge_model_usage(
                    update.model_usage,
                    model_usage,
                )
            update.transcript.append(
                {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "decision": "execute_tools",
                            "phase_label": update.phase_label,
                            "reason": _bounded_text(
                                str(turn.get("reason") or ""),
                                limit=240,
                            ),
                            "tool_call_count": len(raw_calls),
                            "execution_status": "blocked_by_no_progress_breaker",
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                }
            )
            update.transcript.append(
                {
                    "role": "user",
                    "content": json.dumps(
                        {
                            "kind": "model_action_loop_breaker",
                            "instruction": (
                                "The identical action batch already failed or ran without "
                                "typed-ledger progress and was not executed again. "
                                "Use the attached repair_facts when present; change the "
                                "selector/action, observe the current form, choose a "
                                "different tool, or record an evidence-backed disposition. Set "
                                "arguments.intentional_refresh=true only for a genuine "
                                "fresh observation after a relevant state change."
                            ),
                            "repeat_count": consecutive,
                            **(
                                {"repair_facts": failed_repair_facts}
                                if failed_repair_facts
                                else {}
                            ),
                            "ready_obligation_ids": ready_obligations[:8],
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                }
            )
            return update, ""
        update.budget["agent_action_signature"] = action_signature
        update.budget["agent_action_ledger_fingerprint"] = ledger_fingerprint
        update.budget["agent_action_stall_count"] = consecutive
    else:
        update.budget.pop("agent_action_signature", None)
        update.budget.pop("agent_action_ledger_fingerprint", None)
        update.budget.pop("agent_action_stall_count", None)

    if (
        decision == "execute_tools"
        and ready_obligations
        and not bool(update.budget.get("claim_repair_active"))
    ):
        # A ready claim is a checkpoint, not a lock on unrelated coverage.  The
        # model may finish a second discovered surface before submitting both
        # claims.  Record that choice so audit/readings can distinguish a
        # deliberate continuation from a missed claim.
        update.memory.append(
            {
                "kind": "claim_ready_continued",
                "obligation_ids": list(ready_obligations),
                "reason": "model_continued_other_verified_coverage",
            }
        )
    _bound_hypotheses(update)
    update.memory = _trim_memory_rows(update.memory)
    update.subagent_messages = update.subagent_messages[-_MAX_SUBAGENT_MESSAGES:]
    all_claims_deduplicated = False

    if decision == "execute_tools":
        raw_tool_calls = list(turn.get("tool_calls") or ())
        if len(raw_tool_calls) > _MAX_TOOL_CALLS_PER_TURN:
            raise ValueError("too_many_tool_calls_in_one_turn")
        tool_calls: list[dict[str, Any]] = []
        for index, row in enumerate(raw_tool_calls):
            if not isinstance(row, dict):
                continue
            call = dict(row)
            control_name = str(
                call.get("tool_id") or call.get("name") or ""
            ).strip().lower()
            if control_name in _CONTROL_TOOL_IDS:
                raise ValueError(
                    f"control_name_is_not_a_tool:{control_name}; "
                    "put it in decision and call a registered tool"
                )
            # A provider may attach the evidence objective once to the model
            # decision instead of repeating it in every function argument.
            # Every registered tool requires ``reason``; carry the model's
            # decision reason into calls that omitted their own.  This is the
            # same fact, not a fabricated rationale, and prevents valid batches
            # from being rejected four times merely for schema placement.
            decision_reason = str(turn.get("reason") or "").strip()
            if decision_reason and not str(call.get("reason") or "").strip():
                call["reason"] = decision_reason
            call["call_id"] = (
                str(call.get("call_id") or call.get("id") or "").strip()
                or f"host-call-{update.turn_index}-{index + 1}"
            )
            tool_calls.append(call)
        if not tool_calls:
            raise ValueError("execute_tools requires at least one tool call")
        call_ids = [
            str(call.get("call_id") or "").strip()
            for call in tool_calls
        ]
        if any(not call_id for call_id in call_ids) or len(set(call_ids)) != len(call_ids):
            raise ValueError("tool_call_ids_must_be_unique_and_non_empty")
        update.pending_tool_calls = tool_calls
        _update_surface_focus(update, turn)
        _record_closure_priority_advisory(update, turn)
    elif decision == "request_gate":
        gate = turn.get("pending_gate")
        if not isinstance(gate, dict) or not gate:
            raise ValueError("request_gate requires pending_gate")
        update.pending_gate = dict(gate)
    elif decision == "submit_claims":
        raw_claims = list(turn.get("claim_submissions") or ())
        if len(raw_claims) > _MAX_CLAIMS_PER_TURN:
            raise ValueError("too_many_claims_in_one_turn")
        claims = [
            dict(row)
            for row in raw_claims
            if isinstance(row, dict)
        ]
        for claim in claims:
            _reconcile_claim_evidence_refs(update, claim)
        if not claims:
            raise ValueError(
                "submit_claims_requires_non_empty_claim_submissions: emit at least one "
                "claim object with obligation_id, target, method, parameter, claim_class, "
                "claim, evidence_refs and report_fields; choose record_state or execute_tools "
                "instead when no claim is ready."
            )
        ready_finding_obligations = {
            obligation_id
            for obligation_id, row in update.obligations.items()
            if isinstance(row, Mapping)
            and str(row.get("status") or "").strip().lower()
            == "ready_for_claim"
            and str(row.get("claim_kind") or row.get("kind") or "finding")
            .strip()
            .lower()
            == "finding"
            and bool(_string_values(row.get("evidence_refs")))
        }
        coverage_only_batch = all(
            str(row.get("claim_kind") or row.get("kind") or "").strip().lower()
            == "coverage"
            or canonical_class_name(
                row.get("claim_class") or row.get("class") or row.get("category")
            )
            in {"target_review", "coverage"}
            for row in claims
        )
        if coverage_only_batch and ready_finding_obligations:
            deferred_ids = sorted(ready_finding_obligations)
            claims = [
                {
                    "obligation_id": obligation_id,
                    "claim_kind": "finding",
                    "claim_class": str(
                        update.obligations[obligation_id].get("claim_class")
                        or update.obligations[obligation_id].get("class")
                        or ""
                    ),
                    "target": str(
                        update.obligations[obligation_id].get("target") or ""
                    ),
                    "method": str(
                        update.obligations[obligation_id].get("method") or "GET"
                    ),
                    "parameter": str(
                        update.obligations[obligation_id].get("parameter") or ""
                    ),
                    "claim_goal": "prove",
                    "evidence_refs": _string_values(
                        update.obligations[obligation_id].get("evidence_refs")
                    ),
                    "report_fields": dict(
                        update.obligations[obligation_id].get("report_fields")
                        or {}
                    ),
                }
                for obligation_id in deferred_ids
            ]
            update.budget["coverage_claim_deferred_for_ready_findings"] = list(
                deferred_ids
            )
            update.transcript.append(
                {
                    "role": "user",
                    "content": json.dumps(
                        {
                            "kind": "coverage_claim_deferred_for_ready_findings",
                            "ready_finding_obligation_ids": deferred_ids,
                            "instruction": (
                                "Coverage-only claims were deferred. The platform "
                                "advanced the already-ready finding obligations from "
                                "their typed evidence so the Judge can settle them; the "
                                "live coverage frontier remains unchanged."
                            ),
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                }
            )
            update.memory.append(
                {
                    "kind": "coverage_claim_deferred_for_ready_findings",
                    "obligation_ids": list(deferred_ids),
                    "turn_index": update.turn_index,
                }
            )
        claim_obligations: set[str] = set()
        accepted_semantic_claims = {
            identity: obligation_id
            for obligation_id, row in update.obligations.items()
            if isinstance(row, Mapping)
            and str(row.get("status") or "").strip().lower() == "accepted"
            for identity in (_hypothesis_semantic_identity(row),)
            if identity is not None
        }
        claims_by_semantic: dict[tuple[str, str, str, str], str] = {}
        accepted_surface_claims = [
            (obligation_id, dict(row))
            for obligation_id, row in update.obligations.items()
            if isinstance(row, Mapping)
            and str(row.get("status") or "").strip().lower() == "accepted"
        ]
        claims_by_surface: list[tuple[str, dict[str, Any]]] = []
        deduped_claims: list[dict[str, Any]] = []
        contract_deferred_claims: list[dict[str, str]] = []
        claim_binding_deferred_claims: list[dict[str, str]] = []
        claim_identity_deferred_claims: list[dict[str, str]] = []
        submission_obligation_ids: list[str] = []
        terminal_resubmission_obligation_ids: list[str] = []
        cooldown_until_turn = _non_negative_int(
            update.budget.get("claim_lane_cooldown_until_turn")
        )
        deferred_claim_ids = set(
            _string_values(
                update.budget.get("claim_repair_deferred_obligation_ids")
            )
        )
        cooldown_claim_ids: list[str] = []
        ready_claim_obligations = [
            obligation_id
            for obligation_id, row in update.obligations.items()
            if isinstance(row, Mapping)
            and (
                str(row.get("status") or "").strip().lower()
                == "ready_for_claim"
                or (
                    str(row.get("status") or "").strip().lower()
                    == "needs_evidence"
                    and bool(row.get("retry_open"))
                )
            )
        ]
        for claim in claims:
            auto_materialized_obligation_id = ""
            requested_obligation_id = str(
                claim.get("obligation_id")
                or claim.get("obligation_ref")
                or ""
            ).strip()
            bound_from_opportunity = _bind_claim_to_evidence_opportunity(
                update,
                claim,
                requested_obligation_id,
            )
            if bound_from_opportunity:
                requested_obligation_id = ""
            observed_method, observed_parameter = _observed_claim_subject(
                update,
                claim,
            )
            if observed_method:
                claim["method"] = observed_method
            if observed_parameter and not str(
                claim.get("parameter") or claim.get("param") or ""
            ).strip():
                claim["parameter"] = observed_parameter
            requested_was_explicit = bool(
                requested_obligation_id and not bound_from_opportunity
            )
            exact_requested_obligation = (
                requested_was_explicit and requested_obligation_id in update.obligations
            )
            if (
                not requested_obligation_id
                and not bound_from_opportunity
                and len(ready_claim_obligations) == 1
            ):
                requested_obligation_id = ready_claim_obligations[0]
            requested_row = (
                update.obligations.get(requested_obligation_id)
                if requested_obligation_id
                else None
            )
            if (
                isinstance(requested_row, Mapping)
                and _canonical_claim_kind(
                    requested_row.get("claim_kind") or requested_row.get("kind"),
                    default="",
                )
                == "coverage"
                and _canonical_claim_kind(
                    claim.get("claim_kind") or claim.get("kind")
                )
                == "finding"
            ):
                # A coverage container is not a vulnerability identity. The
                # model has already authored the concrete target/class/evidence;
                # materialize that claim as its own hypothesis obligation rather
                # than forcing another free-form ID repair. Judge still decides.
                source_coverage_obligation_id = requested_obligation_id
                requested_obligation_id = ""
                claim.pop("obligation_id", None)
                claim.pop("obligation_ref", None)
                requested_was_explicit = False
                exact_requested_obligation = False
                auto_materialized_obligation_id = _ensure_claim_obligation(
                    update,
                    claim,
                    requested_obligation_id="",
                )
                update.memory.append(
                    {
                        "kind": "claim_rematerialized_from_coverage_container",
                        "coverage_obligation_id": source_coverage_obligation_id,
                        "claim_class": canonical_class_name(
                            claim.get("claim_class")
                            or claim.get("class")
                            or claim.get("category")
                        ),
                        "target": _canonical_endpoint(
                            claim.get("target") or claim.get("url")
                        ),
                        "turn_index": update.turn_index,
                    }
                )
            try:
                obligation_id = auto_materialized_obligation_id or _ensure_claim_obligation(
                    update,
                    claim,
                    requested_obligation_id=requested_obligation_id,
                )
            except ValueError as exc:
                if not str(exc).startswith(
                    "claim_obligation_semantic_mismatch:"
                ):
                    raise
                claim_binding_deferred_claims.append(
                    {
                        "obligation_id": requested_obligation_id,
                        "reason": str(exc),
                    }
                )
                if requested_obligation_id:
                    update.budget["claim_binding_cooldown_obligation_ids"] = list(
                        dict.fromkeys(
                            (
                                *_string_values(
                                    update.budget.get(
                                        "claim_binding_cooldown_obligation_ids"
                                    )
                                ),
                                requested_obligation_id,
                            )
                        )
                    )
                    update.budget["claim_binding_cooldown_until_turn"] = max(
                        _non_negative_int(
                            update.budget.get("claim_binding_cooldown_until_turn")
                        ),
                        update.turn_index + 2,
                    )
                _remember_deferred_claim(update, claim, reason=str(exc))
                update.memory.append(
                    {
                        "kind": "claim_binding_deferred",
                        "obligation_id": requested_obligation_id,
                        "reason": str(exc),
                        "turn_index": update.turn_index,
                    }
                )
                continue
            if not obligation_id or obligation_id not in update.obligations:
                reason = (
                    "claim_requires_known_obligation:"
                    f"{requested_obligation_id or '<empty>'}"
                )
                claim_identity_deferred_claims.append(
                    {
                        "obligation_id": requested_obligation_id,
                        "reason": reason,
                    }
                )
                _remember_deferred_claim(update, claim, reason=reason)
                update.memory.append(
                    {
                        "kind": "claim_identity_deferred",
                        "obligation_id": requested_obligation_id,
                        "reason": reason,
                        "turn_index": update.turn_index,
                    }
                )
                continue
            claim["obligation_id"] = obligation_id
            submission_obligation_ids.append(obligation_id)
            bound_obligation = update.obligations[obligation_id]
            _apply_repeated_claim_safe_draft(update, claim, obligation_id)
            claim_evidence_refs = _string_values(
                claim.get("evidence_refs") or claim.get("evidence_ref")
            )
            if claim_evidence_refs:
                ledger_evidence_refs = set(
                    _evidence_reference_aliases(update.evidence_refs)
                )
                ledger_evidence_refs.update(
                    _evidence_reference_aliases(update.evidence_index.keys())
                )
                known_evidence_refs = set(ledger_evidence_refs)
                for fact in update.evidence_facts:
                    if isinstance(fact, Mapping):
                        known_evidence_refs.update(
                            _evidence_reference_aliases(fact.get("evidence_refs"))
                        )
                unknown_evidence_refs = (
                    [
                        reference
                        for reference in claim_evidence_refs
                        if not set(
                            _evidence_reference_aliases([reference])
                        ).intersection(known_evidence_refs)
                    ]
                    if ledger_evidence_refs
                    else []
                )
                if unknown_evidence_refs:
                    reason = (
                        "claim_evidence_ref_unknown:"
                        + ",".join(unknown_evidence_refs[:8])
                    )
                    contract_deferred_claims.append(
                        {"obligation_id": obligation_id, "reason": reason}
                    )
                    _remember_deferred_claim(update, claim, reason=reason)
                    update.obligations[obligation_id] = {
                        **bound_obligation,
                        "status": "testing",
                        "ready_for_claim": False,
                        "evidence_refs": [
                            reference
                            for reference in bound_obligation.get("evidence_refs") or ()
                            if not set(
                                _evidence_reference_aliases([reference])
                            ).intersection(
                                _evidence_reference_aliases(unknown_evidence_refs)
                            )
                        ],
                        "claim_contract_gap": reason,
                        "claim_repair_deferred_at_turn": update.turn_index,
                        "claim_repair_deferred_reason": reason,
                    }
                    update.memory.append(
                        {
                            "kind": "claim_deferred_for_unknown_evidence_ref",
                            "obligation_id": obligation_id,
                            "unknown_evidence_refs": unknown_evidence_refs[:8],
                            "turn_index": update.turn_index,
                        }
                    )
                    continue
            if not str(
                claim.get("claim_class") or claim.get("class") or ""
            ).strip():
                claim["claim_class"] = str(
                    bound_obligation.get("claim_class")
                    or bound_obligation.get("class")
                    or ""
                ).strip()
            if not str(claim.get("claim_kind") or claim.get("kind") or "").strip():
                claim["claim_kind"] = str(
                    bound_obligation.get("claim_kind")
                    or bound_obligation.get("kind")
                    or ""
                ).strip()
            claim_kind = _canonical_claim_kind(
                claim.get("claim_kind")
                or claim.get("kind")
                or bound_obligation.get("claim_kind")
                or bound_obligation.get("kind"),
                default="",
            )
            claim["claim_kind"] = claim_kind
            bound_obligation["claim_kind"] = claim_kind
            exact_revalidation = (
                exact_requested_obligation
                and bool(bound_obligation.get("retry_open"))
            )
            for key in ("target", "method", "parameter"):
                authoritative_value = str(bound_obligation.get(key) or "").strip()
                if exact_requested_obligation and authoritative_value:
                    claim[key] = authoritative_value
                elif not str(claim.get(key) or "").strip():
                    claim[key] = bound_obligation.get(key) or ""
            claim_goal = str(
                claim.get("claim_goal")
                or claim.get("goal")
                or update.obligations[obligation_id].get("claim_goal")
                or "prove"
            ).strip().lower()
            if claim_goal not in {"prove", "refute"}:
                claim_goal = "prove"
            claim["claim_goal"] = claim_goal
            update.obligations[obligation_id]["claim_goal"] = claim_goal
            lane_signature = _claim_lane_surface_signature(
                str(
                    bound_obligation.get("claim_class")
                    or claim.get("claim_class")
                    or claim.get("class")
                    or ""
                ),
                str(bound_obligation.get("target") or claim.get("target") or ""),
                str(bound_obligation.get("method") or claim.get("method") or ""),
                str(bound_obligation.get("parameter") or claim.get("parameter") or ""),
            )
            cooldown_signatures = update.budget.get(
                "claim_lane_cooldown_signatures"
            )
            if lane_signature and isinstance(cooldown_signatures, Mapping):
                cooldown_until = _non_negative_int(
                    cooldown_signatures.get(lane_signature)
                )
                if update.turn_index < cooldown_until:
                    deferred_claim_ids.add(obligation_id)
            update.memory.append(
                {
                    "kind": (
                        "claim_obligation_auto_bound"
                        if not requested_was_explicit
                        else "claim_obligation_bound"
                    ),
                    "requested": requested_obligation_id,
                    "resolved": obligation_id,
                    "reason": (
                        "semantic_or_exact_match"
                        if requested_obligation_id
                        else "claim_semantics"
                    ),
                }
            )
            if (
                deferred_claim_ids
                and obligation_id in deferred_claim_ids
                and update.turn_index < cooldown_until_turn
            ):
                current_lane_gap = _missing_claim_lane_evidence(
                    update,
                    claim_class=str(
                        bound_obligation.get("claim_class")
                        or claim.get("claim_class")
                        or claim.get("class")
                        or ""
                    ),
                    claim_kind=claim_kind,
                    claim_text=_claim_preflight_text(claim),
                    effect_kind=str(
                        bound_obligation.get("effect_kind")
                        or claim.get("effect_kind")
                        or ""
                    ),
                    target=str(
                        bound_obligation.get("target")
                        or claim.get("target")
                        or ""
                    ),
                    evidence_refs=_string_values(
                        claim.get("evidence_refs")
                        or claim.get("evidence_ref")
                    ),
                    claim_goal=claim_goal,
                    contract=bound_obligation,
                )
                if current_lane_gap:
                    cooldown_claim_ids.append(obligation_id)
                    _remember_deferred_claim(
                        update,
                        claim,
                        reason=current_lane_gap,
                    )
                    update.memory.append(
                        {
                            "kind": "claim_lane_cooldown_enforced",
                            "obligation_id": obligation_id,
                            "cooldown_until_turn": cooldown_until_turn,
                            "reason": current_lane_gap,
                            "turn_index": update.turn_index,
                        }
                    )
                    continue
                # A cooldown suppresses repeated submissions of the same
                # insufficient evidence. It must not suppress a retry that
                # now satisfies the typed proof lane.
                deferred_claim_ids.discard(obligation_id)
                remaining_deferred = sorted(deferred_claim_ids)
                if remaining_deferred:
                    update.budget["claim_repair_deferred_obligation_ids"] = (
                        remaining_deferred
                    )
                else:
                    update.budget.pop(
                        "claim_repair_deferred_obligation_ids",
                        None,
                    )
                    update.budget.pop("claim_lane_cooldown_until_turn", None)
                    update.budget.pop("claim_lane_deferred_reason", None)
                bound_obligation.pop("claim_contract_gap", None)
                bound_obligation.pop("claim_repair_deferred_reason", None)
                update.memory.append(
                    {
                        "kind": "claim_lane_cooldown_cleared_by_typed_evidence",
                        "obligation_id": obligation_id,
                        "turn_index": update.turn_index,
                    }
                )
            if obligation_id != requested_obligation_id:
                claim["obligation_id"] = obligation_id
                update.memory.append(
                    {
                        "kind": "claim_obligation_alias_resolved",
                        "requested": requested_obligation_id,
                        "resolved": obligation_id,
                    }
                )
            if obligation_id in claim_obligations:
                # Duplicate rows in one model batch describe one proof unit.
                # Merge any extra evidence instead of burning a repair turn.
                canonical_claim = next(
                    row for row in deduped_claims
                    if str(row.get("obligation_id") or "") == obligation_id
                )
                canonical_claim["evidence_refs"] = list(
                    dict.fromkeys(
                        (
                            *_string_values(canonical_claim.get("evidence_refs")),
                            *_string_values(
                                claim.get("evidence_refs") or claim.get("evidence_ref")
                            ),
                        )
                    )
                )
                update.memory.append(
                    {
                        "kind": "duplicate_claim_submission_merged",
                        "obligation_id": obligation_id,
                    }
                )
                continue
            claim_obligations.add(obligation_id)
            obligation = update.obligations[obligation_id]
            semantic_identity = _hypothesis_semantic_identity(
                {**obligation, **claim}
            )
            semantic_canonical_id = None
            if semantic_identity is not None and not exact_revalidation:
                semantic_canonical_id = (
                    accepted_semantic_claims.get(semantic_identity)
                    or claims_by_semantic.get(semantic_identity)
                )
            canonical_id = semantic_canonical_id
            if not canonical_id and not exact_requested_obligation:
                # A surface-only match is a broad duplicate heuristic. It may
                # collapse a newly submitted sibling claim, but it must never
                # override an exact requested obligation whose semantic identity
                # (including parameter) differs from the accepted finding.
                canonical_id = next(
                    (
                        existing_id
                        for existing_id, existing_claim in (
                            *accepted_surface_claims,
                            *claims_by_surface,
                        )
                        if existing_id != obligation_id
                        and _claims_share_surface(claim, existing_claim)
                    ),
                    None,
                )
            obligation_status = str(obligation.get("status") or "").strip().lower()
            if (
                canonical_id
                and canonical_id != obligation_id
                and obligation_status not in _TERMINAL_OBLIGATION_STATUSES
            ):
                canonical = update.obligations[canonical_id]
                if (
                    not str(canonical.get("parameter") or "").strip()
                    and str(claim.get("parameter") or claim.get("param") or "").strip()
                ):
                    canonical["method"] = str(
                        claim.get("method") or canonical.get("method") or "GET"
                    ).strip().upper()
                    canonical["parameter"] = str(
                        claim.get("parameter") or claim.get("param") or ""
                    ).strip()
                    canonical["target"] = str(
                        claim.get("target") or canonical.get("target") or ""
                    ).strip()
                canonical["evidence_refs"] = list(
                    dict.fromkeys(
                        (
                            *_string_values(canonical.get("evidence_refs")),
                            *_string_values(
                                claim.get("evidence_refs")
                                or claim.get("evidence_ref")
                            ),
                        )
                    )
                )[-24:]
                update.obligations[obligation_id] = {
                    **obligation,
                    "status": "not_attempted",
                    "decided_by": "dedup_gate",
                    "duplicate_of": canonical_id,
                    "reason": (
                        "Semantic duplicate of accepted finding "
                        f"{canonical_id}; evidence was merged."
                    ),
                }
                update.memory.append(
                    {
                        "kind": "duplicate_claim_merged",
                        "duplicate_obligation_id": obligation_id,
                        "canonical_obligation_id": canonical_id,
                    }
                )
                continue
            if (
                obligation_status in _JUDGE_ONLY_OBLIGATION_STATUSES
                and not bool(obligation.get("retry_open"))
            ):
                revision = _open_revision_from_terminal_resubmission(
                    update,
                    obligation,
                    claim,
                )
                if revision is not None:
                    previous_obligation_id = obligation_id
                    obligation_id, obligation = revision
                    claim["obligation_id"] = obligation_id
                    if previous_obligation_id in submission_obligation_ids:
                        submission_obligation_ids.remove(previous_obligation_id)
                    submission_obligation_ids.append(obligation_id)
                    exact_revalidation = True
                    update.memory.append(
                        {
                            "kind": "terminal_claim_routed_to_new_revision",
                            "terminal_obligation_id": previous_obligation_id,
                            "revision_obligation_id": obligation_id,
                            "turn_index": update.turn_index,
                        }
                    )
                else:
                    terminal_evidence = _string_values(
                        claim.get("evidence_refs") or claim.get("evidence_ref")
                    )
                    update.memory.append(
                        {
                            "kind": "terminal_claim_resubmission_ignored",
                            "obligation_id": obligation_id,
                            "status": obligation.get("status"),
                            "evidence_ref_count": len(terminal_evidence),
                        }
                    )
                    terminal_resubmission_obligation_ids.append(obligation_id)
                    continue
            claim_class_for_lane = str(
                obligation.get("claim_class")
                or claim.get("claim_class")
                or claim.get("class")
                or ""
            )
            augmented_refs = _augment_auth_context_evidence_refs(
                update,
                claim_class=claim_class_for_lane,
                target=str(obligation.get("target") or claim.get("target") or ""),
                evidence_refs=_string_values(
                    claim.get("evidence_refs") or claim.get("evidence_ref")
                ),
            )
            if augmented_refs:
                claim["evidence_refs"] = augmented_refs
            missing_lane_evidence = _missing_claim_lane_evidence(
                update,
                claim_class=claim_class_for_lane,
                claim_kind=claim_kind,
                claim_text=_claim_preflight_text(claim),
                effect_kind=str(
                    obligation.get("effect_kind")
                    or claim.get("effect_kind")
                    or ""
                ),
                target=str(obligation.get("target") or claim.get("target") or ""),
                evidence_refs=_string_values(
                    claim.get("evidence_refs") or claim.get("evidence_ref")
                ),
                claim_goal=claim_goal,
                contract=obligation,
            )
            if missing_lane_evidence:
                # One under-proven claim must not discard independently valid
                # claims in the same model batch. R94 paired a valid CSRF claim
                # with a stored-XSS claim whose browser evidence had not been
                # recorded yet; the single raised contract error discarded both.
                # Keep the under-proven obligation open and cool it down, while
                # allowing the rest of the batch to reach the independent Judge.
                lane_signature = _claim_lane_surface_signature(
                    claim_class_for_lane,
                    str(obligation.get("target") or claim.get("target") or ""),
                    str(obligation.get("method") or claim.get("method") or ""),
                    str(
                        obligation.get("parameter")
                        or claim.get("parameter")
                        or ""
                    ),
                )
                if lane_signature:
                    cooldowns = dict(
                        update.budget.get("claim_lane_cooldown_signatures") or {}
                    )
                    cooldowns[lane_signature] = max(
                        _non_negative_int(cooldowns.get(lane_signature)),
                        update.turn_index + 2,
                    )
                    update.budget["claim_lane_cooldown_signatures"] = cooldowns
                deferred_claim = {
                    "obligation_id": obligation_id,
                    "reason": missing_lane_evidence,
                }
                contract_deferred_claims.append(deferred_claim)
                _remember_deferred_claim(
                    update,
                    claim,
                    reason=missing_lane_evidence,
                )
                update.obligations[obligation_id] = {
                    **obligation,
                    "status": "testing",
                    "ready_for_claim": False,
                    "claim_contract_gap": missing_lane_evidence,
                    "claim_repair_deferred_at_turn": update.turn_index,
                    "claim_repair_deferred_reason": missing_lane_evidence,
                }
                update.memory.append(
                    {
                        "kind": "claim_deferred_for_missing_proof_lane",
                        "obligation_id": obligation_id,
                        "reason": missing_lane_evidence,
                        "turn_index": update.turn_index,
                    }
                )
                continue
            report_fields = _normalize_report_fields(
                claim.get("report_fields") or claim.get("report")
            )
            claim["report_fields"] = report_fields
            class_report_mismatch = _claim_report_class_consistency_error(
                claim_class_for_lane,
                report_fields,
            )
            if class_report_mismatch:
                contract_deferred_claims.append(
                    {
                        "obligation_id": obligation_id,
                        "reason": class_report_mismatch,
                    }
                )
                _remember_deferred_claim(
                    update,
                    claim,
                    reason=class_report_mismatch,
                )
                update.obligations[obligation_id] = {
                    **obligation,
                    "status": "testing",
                    "ready_for_claim": False,
                    "claim_contract_gap": class_report_mismatch,
                    "claim_repair_deferred_at_turn": update.turn_index,
                    "claim_repair_deferred_reason": class_report_mismatch,
                }
                update.memory.append(
                    {
                        "kind": "claim_deferred_for_class_report_mismatch",
                        "obligation_id": obligation_id,
                        "reason": class_report_mismatch,
                        "turn_index": update.turn_index,
                    }
                )
                continue
            obligation_kind = _canonical_claim_kind(
                obligation.get("claim_kind")
                or obligation.get("kind"),
                default="",
            )
            obligation["claim_kind"] = obligation_kind
            if obligation_kind in {"finding", "objective"}:
                missing_report_fields = [
                    field
                    for field in _REQUIRED_FINDING_REPORT_FIELDS
                    if not str(report_fields.get(field) or "").strip()
                ]
                if missing_report_fields:
                    raise ValueError(
                        "claim_report_fields_missing:"
                        f"{obligation_id}:{','.join(missing_report_fields)}"
                    )
                obligation["report_fields"] = report_fields
            used_source_kinds = set(update.source_tools_used)
            declared_source_claims = {
                str(row.get("claim_id") or "").strip()
                for row in update.source_usage
                if isinstance(row, Mapping)
                and str(row.get("claim_id") or "").strip()
                and (
                    _string_values(row.get("sources"))
                    or str(row.get("no_source_reason") or "").strip()
                )
            }
            declared_session_scope = any(
                isinstance(row, Mapping)
                and str(row.get("scope") or "claim").strip().lower() == "session"
                and str(row.get("decided_by") or "model").strip().lower() == "model"
                and (
                    _string_values(row.get("sources"))
                    or str(row.get("no_source_reason") or "").strip()
                )
                for row in update.source_usage
            )
            if (
                used_source_kinds
                and not declared_session_scope
                and obligation_id not in declared_source_claims
            ):
                # Source tools are session-scoped while claims are obligation-
                # scoped.  r60 showed that making this a hard error after one
                # Skill lookup rejected later unrelated but fully evidenced
                # claims and exhausted the whole run.  Preserve the claim for
                # Judge and record a named provenance gap; the source-usage gate
                # remains visible in scoring and the model can attribute future
                # claims explicitly.
                if not bool(update.budget.get("source_usage_session_gap_recorded")):
                    update.source_usage.append(
                        {
                            "claim_id": "session",
                            "scope": "session",
                            "class": "",
                            "sources": [],
                            "source_refs": [],
                            "query": "",
                            "outcome": "",
                            "no_source_reason": (
                                "settlement_source_attribution_missing:"
                                if settlement_mode
                                else "platform_observed_unattributed_source_tools:"
                            )
                            + ",".join(sorted(used_source_kinds)),
                            "decided_by": "platform",
                            "turn_index": update.turn_index,
                        }
                    )
                    update.budget["source_usage_session_gap_recorded"] = True
                    update.budget["source_usage_gap_count"] = (
                        _non_negative_int(update.budget.get("source_usage_gap_count"))
                        + 1
                    )
            if semantic_identity is not None:
                claims_by_semantic[semantic_identity] = obligation_id
            claims_by_surface.append((obligation_id, dict(claim)))
            deduped_claims.append(claim)
            _clear_deferred_claim(update, claim)
        if claim_binding_deferred_claims:
            has_nonclaim_state_progress = bool(
                hypothesis_updates
                or memory_updates
                or input_unit_updates
                or surface_endpoint_updates
                or target_resource_updates
                or target_relation_updates
                or target_flow_updates
                or surface_review_updates
            )
            update.transcript.append(
                {
                    "role": "user",
                    "content": json.dumps(
                        {
                            "kind": "claim_binding_partitioned",
                            "deferred_claims": claim_binding_deferred_claims,
                            "submitted_claim_count": len(deduped_claims),
                            "instruction": (
                                "Only claims whose exact obligation identity "
                                "conflicted were deferred. Valid claims in this "
                                "batch proceed to the Judge. Repair the named "
                                "target/method/parameter/class identity or open "
                                "a distinct correctly scoped hypothesis."
                            ),
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                }
            )
            if not deduped_claims and not has_nonclaim_state_progress:
                raise ValueError(claim_binding_deferred_claims[0]["reason"])
        if claim_identity_deferred_claims:
            has_nonclaim_state_progress = bool(
                hypothesis_updates
                or memory_updates
                or input_unit_updates
                or surface_endpoint_updates
                or target_resource_updates
                or target_relation_updates
                or target_flow_updates
                or surface_review_updates
            )
            update.transcript.append(
                {
                    "role": "user",
                    "content": json.dumps(
                        {
                            "kind": "claim_identity_partitioned",
                            "deferred_claims": claim_identity_deferred_claims,
                            "submitted_claim_count": len(deduped_claims),
                            "instruction": (
                                "Only claims without a resolvable obligation "
                                "identity were deferred. Valid claims in this batch "
                                "proceed to the Judge. Repair the missing target, "
                                "method, parameter, class, claim text, or exact "
                                "opportunity reference instead of resubmitting an "
                                "empty identity."
                            ),
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                }
            )
            if not deduped_claims and not has_nonclaim_state_progress:
                raise ValueError(claim_identity_deferred_claims[0]["reason"])
        if contract_deferred_claims:
            deferred_ids = [
                row["obligation_id"] for row in contract_deferred_claims
            ]
            update.budget["claim_repair_deferred_obligation_ids"] = list(
                dict.fromkeys(
                    (
                        *_string_values(
                            update.budget.get(
                                "claim_repair_deferred_obligation_ids"
                            )
                        ),
                        *deferred_ids,
                    )
                )
            )
            update.budget["claim_lane_cooldown_until_turn"] = max(
                _non_negative_int(
                    update.budget.get("claim_lane_cooldown_until_turn")
                ),
                update.turn_index + 2,
            )
            update.budget["claim_lane_deferred_reason"] = (
                "claim_lane_evidence_missing"
            )
            update.transcript.append(
                {
                    "role": "user",
                    "content": json.dumps(
                        {
                            "kind": "claim_batch_partitioned",
                            "deferred_claims": contract_deferred_claims,
                            "submitted_claim_count": len(deduped_claims),
                            "instruction": (
                                "Only claims missing their typed proof lane were "
                                "deferred. Do not resubmit them from the same evidence; "
                                "continue their target proof lanes. Valid claims in this "
                                "batch proceed to the independent Judge."
                            ),
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                }
            )
        if not deduped_claims and contract_deferred_claims:
            raise ValueError(
                "claim_lane_evidence_missing:"
                + json.dumps(
                    {"deferred_claims": contract_deferred_claims},
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                )
            )
        if not deduped_claims and cooldown_claim_ids:
            cooldown_gap_message = {
                "kind": "claim_lane_cooldown",
                "obligation_ids": list(dict.fromkeys(cooldown_claim_ids)),
                "cooldown_until_turn": cooldown_until_turn,
                "instruction": (
                    "These claims were deferred before this turn. Do not resubmit "
                    "them from the same evidence. Continue target testing or use "
                    "record_state for unrelated observed coverage until the cooldown "
                    "expires and the missing typed proof-lane evidence exists."
                ),
            }
            # Clearing the claim queue must also clear the verify route. The
            # R121 failure came from keeping loop_condition=verify_claims after
            # this branch had removed every claim, so the Host called Judge
            # with an empty tuple and terminated on no rows.
            update.loop_condition = ""
            all_claims_deduplicated = True
        elif not deduped_claims:
            duplicate_signature = _claim_submission_batch_signature(raw_claims)
            semantic_signature = _claim_submission_semantic_signature(claims)
            prior_signature = str(
                update.budget.get("semantic_duplicate_submit_signature") or ""
            )
            prior_semantic_signature = str(
                update.budget.get("semantic_duplicate_submit_semantic_signature")
                or ""
            )
            duplicate_count = (
                _non_negative_int(
                    update.budget.get("semantic_duplicate_submit_count")
                )
                + 1
                if prior_signature == duplicate_signature
                or (
                    semantic_signature
                    and prior_semantic_signature == semantic_signature
                )
                else 1
            )
            update.budget["semantic_duplicate_submit_signature"] = duplicate_signature
            update.budget["semantic_duplicate_submit_semantic_signature"] = (
                semantic_signature
            )
            update.budget["semantic_duplicate_submit_count"] = duplicate_count
            if terminal_resubmission_obligation_ids:
                terminal_resubmit_count = (
                    _non_negative_int(
                        update.budget.get("terminal_claim_resubmission_count")
                    )
                    + 1
                )
                update.budget["terminal_claim_resubmission_count"] = (
                    terminal_resubmit_count
                )
                if bool(update.budget.get("settlement_mode")):
                    update.budget["claim_submission_cooldown_until_turn"] = max(
                        _non_negative_int(
                            update.budget.get("claim_submission_cooldown_until_turn")
                        ),
                        update.turn_index + 4,
                    )
                    update.budget[
                        "claim_submission_cooldown_obligation_ids"
                    ] = list(dict.fromkeys(terminal_resubmission_obligation_ids))
                update.transcript.append(
                    {
                        "role": "user",
                        "content": json.dumps(
                            {
                                "kind": "terminal_claim_resubmission_ignored",
                                "obligation_ids": list(
                                    dict.fromkeys(
                                        terminal_resubmission_obligation_ids
                                    )
                                ),
                                "instruction": (
                                    "These obligations are already terminal. Do not "
                                    "resubmit them with changed refs or prose. If tools "
                                    "are frozen, finish and include exact "
                                    "surface_review_records for any remaining triage debt."
                                ),
                            },
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                    }
                )
            update.memory.append(
                {
                    "kind": "submit_claims_all_semantic_duplicates",
                    "count": len(claims),
                    "turn_index": update.turn_index,
                }
            )
            if duplicate_count >= 2:
                # A second identical duplicate submission is a state-machine
                # loop, not useful proof work. Stop the repair lane and return
                # control to exploration so the model cannot burn the turn
                # budget resubmitting the same terminal surface.
                update.budget["semantic_duplicate_breaker_tripped"] = True
                update.budget["semantic_duplicate_breaker_turn"] = update.turn_index
                update.budget["claim_submission_cooldown_until_turn"] = (
                    update.turn_index + 8
                )
                update.budget["claim_submission_cooldown_obligation_ids"] = list(
                    dict.fromkeys(
                        terminal_resubmission_obligation_ids
                        or submission_obligation_ids
                    )
                )
                update.budget["claim_repair_active"] = False
                update.budget["claim_repair_obligation_ids"] = []
                update.budget["claim_repair_deferred_obligation_ids"] = []
                update.memory.append(
                    {
                        "kind": "semantic_duplicate_breaker_tripped",
                        "count": len(claims),
                        "turn_index": update.turn_index,
                    }
                )
                unresolved_mechanisms: list[dict[str, Any]] = []
                try:
                    for row in coverage_resolution_reading(update).get(
                        "unresolved"
                    ) or ():
                        if not isinstance(row, Mapping):
                            continue
                        unit = row.get("unit") if isinstance(row.get("unit"), Mapping) else {}
                        claim_class = canonical_class_name(row.get("class"))
                        endpoint = _canonical_endpoint(unit.get("endpoint"))
                        if not claim_class or not endpoint:
                            continue
                        contract = proof_lane_contract(
                            claim_class,
                            effect_kind=str(row.get("effect_kind") or ""),
                        )
                        unresolved_mechanisms.append(
                            {
                                "class": claim_class,
                                "effect_kind": str(row.get("effect_kind") or "custom"),
                                "endpoint": endpoint,
                                "method": str(unit.get("method") or "GET").strip().upper(),
                                "name": str(unit.get("name") or "").strip(),
                                "evidence_shape": _bounded_text(
                                    str(row.get("evidence_shape") or ""),
                                    limit=160,
                                ),
                                "tools": list(
                                    _string_values(contract.get("candidate_tools"))
                                )[:6],
                            }
                        )
                except (TypeError, ValueError):
                    unresolved_mechanisms = []
                update.transcript.append(
                    _guidance_transcript_message(
                        {
                            "kind": "semantic_duplicate_breaker",
                            "instruction": (
                                "The same claim batch has resolved to terminal "
                                "semantic duplicates twice. Do not resubmit it. "
                                "Switch to execute_tools on a distinct live "
                                "mechanism below; do not open another claim-repair "
                                "phrase of the same terminal obligation. Record "
                                "state or finish only when the canonical frontier "
                                "permits it."
                            ),
                            "unresolved_mechanisms": unresolved_mechanisms[:4],
                        }
                    )
                )
            update.loop_condition = ""
            all_claims_deduplicated = True
        update.claim_submissions = deduped_claims
    elif decision == "finish":
        settlement = settlement_reading(update)
        triage_obligation_ids, triage_opportunity_ids = claim_ready_ids(
            update
        )
        triage_rejections = _non_negative_int(
            update.budget.get("settlement_finish_triage_rejections")
        )
        finish_correction_count = _non_negative_int(
            update.budget.get("settlement_finish_correction_count")
        )
        target_unreachable = bool(settlement.get("target_unreachable")) or isinstance(
            update.budget.get("target_unreachable"), Mapping
        )
        settlement_safe_drafts: list[dict[str, Any]] = []
        safe_draft_auto_count = _non_negative_int(
            update.budget.get("settlement_safe_draft_auto_submit_count")
        )
        if (
            bool(update.budget.get("settlement_mode"))
            and (triage_obligation_ids or triage_opportunity_ids)
            and safe_draft_auto_count < 2
            and not target_unreachable
        ):
            settlement_safe_drafts = _settlement_safe_claim_drafts(
                update,
                triage_obligation_ids,
                triage_opportunity_ids,
            )
        source_attribution_rejections = _non_negative_int(
            update.budget.get("settlement_finish_source_attribution_rejections")
        )
        if settlement_safe_drafts:
            update.budget["settlement_safe_draft_auto_submit_count"] = (
                safe_draft_auto_count + 1
            )
            update.budget["settlement_safe_draft_auto_submit_ids"] = [
                str(row.get("obligation_id") or "") for row in settlement_safe_drafts
            ]
            update.claim_submissions = settlement_safe_drafts
            update.loop_condition = VERIFY_CLAIMS
            decision = "submit_claims"
            update.memory.append(
                {
                    "kind": "settlement_safe_drafts_submitted",
                    "obligation_ids": [
                        str(row.get("obligation_id") or "")
                        for row in settlement_safe_drafts
                    ],
                    "claim_classes": [
                        str(row.get("claim_class") or "")
                        for row in settlement_safe_drafts
                    ],
                    "turn_index": update.turn_index,
                    "instruction": (
                        "The model finished after tool freeze while exact claim-ready "
                        "evidence remained. The platform submitted only conservative "
                        "drafts projected from those evidence refs; the independent "
                        "Judge remains authoritative."
                    ),
                }
            )
        elif (
            bool(update.budget.get("settlement_mode"))
            and (triage_obligation_ids or triage_opportunity_ids)
            and triage_rejections < 1
            and finish_correction_count < 1
            and _settlement_has_followup_turn(update)
            and not target_unreachable
        ):
            update.budget["settlement_finish_triage_rejections"] = (
                triage_rejections + 1
            )
            update.budget["settlement_claim_triage_blocked_ids"] = list(
                dict.fromkeys((*triage_obligation_ids, *triage_opportunity_ids))
            )
            update.budget["settlement_finish_correction_count"] = (
                finish_correction_count + 1
            )
            update.loop_condition = ""
            update.memory.append(
                {
                    "kind": "settlement_finish_rejected_for_claim_triage",
                    "obligation_ids": triage_obligation_ids[:24],
                    "opportunity_ids": triage_opportunity_ids[:24],
                    "turn_index": update.turn_index,
                }
            )
            coverage_gap_message = {
                "kind": "settlement_finish_rejected",
                "reason": "evidence_ready_claim_triage_required",
                "obligation_ids": triage_obligation_ids[:24],
                "opportunity_ids": triage_opportunity_ids[:24],
                "instruction": (
                    "Submit the distinct evidence-ready obligation or opportunity "
                    "with its existing evidence_refs. Do not invent evidence. "
                    "A repeated finish after this one triage correction will be "
                    "recorded as an explicit partial result; it cannot silently "
                    "discard a ready finding."
                ),
            }
        elif (
            bool(update.budget.get("settlement_mode"))
            and not _has_model_session_source_attribution(update)
            and source_attribution_rejections < 1
            and finish_correction_count < 1
            and _settlement_has_followup_turn(update)
            and not target_unreachable
        ):
            update.budget["settlement_finish_source_attribution_rejections"] = 1
            update.budget["settlement_finish_correction_count"] = (
                finish_correction_count + 1
            )
            update.loop_condition = ""
            used_sources = sorted(
                {
                    str(kind)
                    for kind in update.source_tools_used
                    if str(kind) in {"skill", "knowledge", "external_mcp"}
                }
            )
            update.memory.append(
                {
                    "kind": "settlement_finish_rejected_for_source_attribution",
                    "sources": used_sources,
                    "turn_index": update.turn_index,
                }
            )
            coverage_gap_message = {
                "kind": "settlement_finish_rejected",
                "reason": "capability_source_attribution_required",
                "sources": used_sources,
                "instruction": (
                    "Before the next finish, include one source_usage row with "
                    "scope=session and decide whether each used Skill/Knowledge/MCP "
                    "source materially shaped the strategy or finding. If none did, "
                    "provide a concrete no_source_reason. This attribution never "
                    "replaces target evidence. A repeated finish without attribution "
                    "will remain an explicit scoring gap."
                ),
            }
        elif (
            not settlement["safe_to_finish"]
            and bool(update.budget.get("settlement_mode"))
            and target_unreachable
        ):
            update.terminal_status = "budget_exhausted"
            update.loop_condition = ""
            update.budget["exhausted_reason"] = "target_unreachable"
            update.budget["terminal_reason"] = "target_unreachable"
            update.budget["coverage_disposition"] = "partial_after_target_unreachable"
            update.memory.append(
                {
                    "kind": "settlement_target_unreachable_finish_rejected",
                    "turn_index": update.turn_index,
                    "blocking_debt_count": settlement["blocking_debt_count"],
                    "deferrable_debt_count": settlement["deferrable_debt_count"],
                }
            )
        elif (
            not settlement["safe_to_finish"]
            and bool(update.budget.get("settlement_mode"))
            and _settlement_disposition_debts(settlement)
            and finish_correction_count < 1
            and _settlement_has_followup_turn(update)
        ):
            rejection_count = (
                _non_negative_int(
                    update.budget.get(
                        "settlement_finish_disposition_rejections"
                    )
                )
                + 1
            )
            disposition_debts = _settlement_disposition_debts(settlement)
            update.budget[
                "settlement_finish_disposition_rejections"
            ] = rejection_count
            update.budget["settlement_finish_correction_count"] = (
                finish_correction_count + 1
            )
            update.loop_condition = ""
            update.memory.append(
                {
                    "kind": "settlement_finish_rejected_for_disposition",
                    "blocking_debt_count": settlement["blocking_debt_count"],
                    "disposition_debt_count": len(disposition_debts),
                    "turn_index": update.turn_index,
                }
            )
            coverage_gap_message = {
                "kind": "settlement_finish_rejected",
                "reason": "disposition_only_coverage_debt_requires_review",
                "instruction": (
                    "Use one record_state turn to persist model-authored "
                    "applicability_records or surface_review_records for the listed "
                    "already observed units. Use surface_review_records to dispose "
                    "evidence opportunities by exact endpoint/method and cited evidence. "
                    "Do not add target facts or run tools. "
                    "After that bounded disposition, finish with any genuinely "
                    "unresolvable proof debt recorded as truthful partial."
                ),
                "disposition_debts": disposition_debts[:24],
            }
        elif (
            not settlement["safe_to_finish"]
            and bool(update.budget.get("settlement_mode"))
            and not target_unreachable
            and (
                finish_correction_count >= 1
                or not _settlement_has_followup_turn(update)
            )
        ):
            _mark_settlement_truthful_partial(
                update,
                turn=turn,
                claim_ready_obligation_ids=triage_obligation_ids,
                claim_ready_opportunity_ids=triage_opportunity_ids,
                reason=(
                    "repeated_finish_after_one_structured_correction"
                    if finish_correction_count >= 1
                    else "settlement_window_frozen_before_finish"
                ),
            )
        elif not settlement["safe_to_finish"]:
            rejections = int(
                update.budget.get("finish_coverage_rejections") or 0
            ) + 1
            update.budget["finish_coverage_rejections"] = rejections
            update.loop_condition = ""
            blocking_debts = list(settlement["blocking_debts"])
            update.memory.append(
                {
                    "kind": "coverage_requirement",
                    "reason": "completion_policy_blocking_debt",
                    "blocking_debts": blocking_debts[:32],
                    "blocking_debt_count": len(blocking_debts),
                }
            )
            blocking_by_kind: dict[str, list[dict[str, Any]]] = {}
            for row in blocking_debts:
                blocking_by_kind.setdefault(str(row.get("kind") or ""), []).append(row)
            coverage_gap_message = {
                "kind": "finish_rejected",
                "reason": "completion_policy_blocking_debt",
                "attempt": rejections,
                "remaining": list(
                    settlement.get("uncovered_candidate_inputs") or ()
                )[:64],
                "instruction": (
                    "Only completion_policy blocking debt prevents finish. Resolve the "
                    "listed proof/mechanism/input/mutation/triage items with real evidence. "
                    "Low-value visited surfaces already classified as deferrable must not "
                    "consume another proof turn."
                ),
                "blocking_debts": blocking_debts[:64],
                "blocking_debt_count": len(blocking_debts),
                "remaining_coverage_requirements": list(
                    settlement["unresolved_coverage_requirements"]
                )[:64],
                "unreviewed_applicability_units": list(
                    settlement["unreviewed_applicability_units"]
                )[:40],
                "unvisited_surface_endpoints": list(
                    settlement["unvisited_surface_endpoints"]
                ),
                "unresolved_surface_reviews": blocking_by_kind.get(
                    "surface_review", []
                ),
                "unresolved_durable_mutations": blocking_by_kind.get(
                    "mutation", []
                ),
                "deferrable_debt_count": int(
                    settlement.get("deferrable_debt_count") or 0
                ),
            }
        else:
            deferred_debts = list(settlement["deferrable_debts"])
            update.budget["finish_decision_completion_safe"] = True
            update.budget["finish_decision_deferred_debt_count"] = len(deferred_debts)
            update.budget["finish_decision_deferred_debt"] = deferred_debts[:64]
    deferred_control_calls = turn.get("_provider_deferred_control_calls")
    if isinstance(deferred_control_calls, list) and deferred_control_calls:
        update.memory.append(
            {
                "kind": "provider_control_deferred_after_target_action",
                "calls": deferred_control_calls[:4],
                "turn_index": update.turn_index,
            }
        )
    # Durable provenance for the model-authored decision.  The provider chooses
    # every Host action; without this record the participation reader can only
    # see older graph-level decisions and falsely reports that the platform
    # decided the target session.
    update.last_decision = {
        "schema_version": "netsec.host_model_decision/1",
        "decision": decision,
        "decided_by": "model",
        "phase_label": update.phase_label,
        "turn_index": update.turn_index,
        "reason": _bounded_text(turn.get("reason") or "", limit=600),
        "tool_ids": [
            str(call.get("tool_id") or "")
            for call in update.pending_tool_calls
            if str(call.get("tool_id") or "")
        ],
        "hypothesis_ids": [
            str(row.get("id") or "")
            for row in hypothesis_updates
            if isinstance(row, Mapping)
            if str(row.get("id") or "")
        ],
        "hypothesis_update_count": len(hypothesis_updates),
        "claim_obligation_ids": [
            str(
                claim.get("obligation_id")
                or claim.get("obligation_ref")
                or ""
            )
            for claim in update.claim_submissions
            if str(claim.get("obligation_id") or claim.get("obligation_ref") or "")
        ],
    }
    prompt_metrics = turn.get("_host_target_prompt_metrics")
    if isinstance(prompt_metrics, Mapping):
        _record_context_metric(update, prompt_metrics)
    model_usage = turn.get("_host_target_model_usage") or turn.get("usage")
    if isinstance(model_usage, Mapping):
        update.model_usage = _merge_model_usage(update.model_usage, model_usage)
    public_turn = {
        key: value
        for key, value in turn.items()
        if not str(key).startswith("_host_target_")
    }
    # Typed state is the authoritative copy of hypotheses, coverage records and
    # report fields.  Repeating those arrays in append-only history made every
    # later provider call pay for the same data again and caused r42's seven
    # transcript compactions.  Keep only the decision trace and bounded counts;
    # provider tool calls remain in their required paired field below.
    transcript_turn = {
        "decision": decision,
        "phase_label": public_turn.get("phase_label"),
        "reason": _bounded_text(public_turn.get("reason") or "", limit=240),
        "tool_call_count": len(update.pending_tool_calls),
        "hypothesis_update_count": len(hypothesis_updates),
        "claim_count": len(update.claim_submissions),
        "applicability_update_count": len(raw_applicability or ()),
        "surface_review_update_count": len(surface_review_updates),
        "deferred_coverage_update_count": len(deferred_coverage_updates),
        "input_unit_update_count": len(input_unit_updates),
        "surface_endpoint_update_count": len(surface_endpoint_updates),
        "target_resource_update_count": len(target_resource_updates),
        "target_relation_update_count": len(target_relation_updates),
        "target_flow_update_count": len(target_flow_updates),
        "applicability_record_total": len(update.applicability_records),
        "surface_review_record_total": len(update.surface_review_records),
        "deferred_coverage_record_total": len(
            update.deferred_coverage_records
        ),
        "input_point_total": len(update.input_points),
        "discovered_endpoint_total": len(update.discovered_endpoints),
    }
    if decision == "submit_claims":
        # Full report_fields are durable on the obligations and are handed to
        # the claim Judge directly.  Repeating every PoC and remediation
        # paragraph in the append-only transcript on later turns spent thousands
        # of tokens per claim without adding a fact the state tail could not
        # identify.
        transcript_turn = {
            **transcript_turn,
            "claim_obligation_ids": [
                str(
                    claim.get("obligation_id")
                    or claim.get("obligation_ref")
                    or ""
                )
                for claim in update.claim_submissions
            ],
            "claim_report_titles": [
                str((claim.get("report_fields") or {}).get("title") or "")[:200]
                for claim in update.claim_submissions
                if isinstance(claim.get("report_fields"), Mapping)
            ],
        }
    assistant_message = {
        "role": "assistant",
        "content": _bounded_text(redact_secrets(transcript_turn), limit=12_000),
    }
    if decision == "execute_tools":
        # Provider protocols require each tool-role result to answer an
        # assistant tool call with the same id.  Keeping only the JSON
        # decision text made the following tool rows invalid on the next
        # request (DeepSeek rejects them with HTTP 400).
        assistant_message["tool_calls"] = provider_tool_calls(
            update.pending_tool_calls
        )
    update.transcript.append(assistant_message)
    if coverage_gap_message is not None:
        update.transcript.append(_guidance_transcript_message(coverage_gap_message))
    if cooldown_gap_message is not None:
        update.transcript.append(_guidance_transcript_message(cooldown_gap_message))
    update.budget.pop("contract_repair_without_tools", None)
    update.budget.pop("claim_submit_repair_active", None)
    update.budget.pop("claim_submit_repair_obligation_ids", None)
    update.budget.pop("claim_submit_repair_opportunity_ids", None)
    update.budget.pop("tool_action_contract_repair_attempts", None)
    # A valid decision proves the repair lane recovered.  The lifetime count is
    # retained for telemetry, but only a consecutive run of the same malformed
    # decision should exhaust the repair allowance.
    update.budget.pop("consecutive_model_contract_failures", None)
    update.budget.pop("model_contract_failure_signature", None)
    update.budget.pop("contract_recovery_mode", None)
    objective_satisfied = bool(
        bool(update.objective_scope.get("benchmark_mode"))
        and objective_contract_outcome(update).get("satisfied")
    )
    if objective_satisfied:
        update.budget["objective_contract_satisfied"] = True
        if settlement_ready_for_finish(update):
            update.budget["settlement_auto_finish_reason"] = (
                "objective_contract_satisfied"
            )
            return update, FINISH
    return update, (
        ""
        if (
            coverage_gap_message is not None
            or cooldown_gap_message is not None
            or decision == "record_state"
            or all_claims_deduplicated
        )
        else decision
    )


def provider_tool_calls(calls: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Convert loop calls to the provider's paired assistant tool-call shape."""

    rows: list[dict[str, Any]] = []
    for call in calls:
        call_id = str(call.get("call_id") or call.get("id") or "").strip()
        tool_id = str(call.get("tool_id") or "").strip()
        if not call_id or not tool_id:
            raise ValueError("provider_tool_call_requires_call_id_and_tool_id")
        arguments = call.get("arguments")
        rendered_arguments = (
            arguments
            if isinstance(arguments, str)
            else json.dumps(arguments or {}, ensure_ascii=False, default=str)
        )
        if len(rendered_arguments) > _MAX_TRANSCRIPT_TOOL_ARGUMENT_CHARS:
            rendered_arguments = json.dumps(
                {
                    "truncated_historical_arguments": rendered_arguments[
                        : max(40, _MAX_TRANSCRIPT_TOOL_ARGUMENT_CHARS - 120)
                    ],
                    "original_chars": len(rendered_arguments),
                    "note": (
                        "Historical call arguments were truncated after execution. "
                        "Use the paired tool result as the observation of record."
                    ),
                },
                ensure_ascii=False,
            )
        rows.append(
            {
                "id": call_id,
                "type": "function",
                "function": {
                    "name": provider_tool_function_name(tool_id),
                    "arguments": rendered_arguments,
                },
            }
        )
    return rows
