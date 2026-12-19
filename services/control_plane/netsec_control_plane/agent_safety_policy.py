from __future__ import annotations

from netsec_v2_contracts import HostRunRecord, RiskMode, ScopePolicySnapshot

from .app_models import AgentSafetyPolicy, FlowStateResponse


def _build_agent_safety_policy(
    *,
    agent_role: str,
    flow_state: FlowStateResponse,
    host_run: HostRunRecord | None,
    scope_snapshot: ScopePolicySnapshot,
) -> AgentSafetyPolicy:
    risk_mode = host_run.handoff.risk_mode if host_run is not None else scope_snapshot.risk_mode
    if agent_role == "web_asset_intelligence":
        return AgentSafetyPolicy(
            risk_mode=risk_mode,
            allowed_tool_groups=(
                "passive_osint",
                "dns_resolution",
                "web_surface_safe_probe",
                "knowledge_lookup",
                "skill_lookup",
                "external_mcp",
                # F80/F81 (§10 decisions 1 and 4, r22): Stage 1 is where the
                # login wall is *met* and where the durable session has to be
                # created for the deterministic crawler to reuse it.  Denying
                # these groups left the lane able to see the wall and unable to
                # do anything about it: `safe_validation` carries the browser
                # session tools and the bounded configured-credential check,
                # `credential_planning` carries the (non-executing) candidate
                # planner, and `test_identity` carries the operator-registered
                # identities the engagement was started with.  `credential_attack`
                # stays blocked here: brute force is the Host lane's job.
                "safe_validation",
                "credential_planning",
                "test_identity",
            ),
            blocked_tool_groups=("rce_exploit", "credential_attack", "impact_test", "post_exploitation", "blind_fuzzing"),
            human_gate_points=("scope_confirmation", "web_surface_assessment", "stage2_handoff"),
            evidence_requirements=(
                "Banner, title, or single string matches are weak signals only.",
                "Tool attempts are not success without current target-side evidence.",
                "Every conclusion must keep source, TTL state, and evidence ids attached.",
            ),
            usage_policy=(
                "Stage 1 remains non-destructive and target-bound. Candidate assets stay candidates until scope confirmation; "
                "deeper exploitation and host control remain gated to Stage 2."
            ),
        )
    if risk_mode is RiskMode.OPEN_MODE:
        return AgentSafetyPolicy(
            risk_mode=risk_mode,
            # Open mode names no group restriction of its own: an empty allow list means
            # "no allow filter" where the one reader is (``_allowed_by_groups``), so the
            # envelope is the registry's own groups minus what the operator's RoE calls out
            # of bounds.  A second hand-written list can only fall behind the registry.
            #
            # The list this replaces was *narrower* than manual_review's: 12 named groups
            # against manual_review's 11, but manual_review held ``credential_attack`` and
            # ``impact_test`` and open mode did not.  Measured on the live host lane
            # (2026-09-21): ``hydra_wordlist_brute`` (group ``credential_attack``) came back
            # as "outside the current allowed tool groups" -- a repair_plan drift -- in the
            # one mode supposed to be the widest, and 12 groups present in the catalog
            # (``zap_analysis``, ``api_testing``, ``dns_enumeration``, ``secret_scanning``,
            # ``payload_generation``, ...) were named by no mode at all.  The risk mode
            # decides who approves an action; the RoE decides what is out of scope.
            allowed_tool_groups=(),
            blocked_tool_groups=("off_scope_targeting",),
            human_gate_points=("stage2_handoff", "checkpoint_resume"),
            evidence_requirements=(
                "A command attempt is not success unless current callback, readback, or before/after evidence proves it.",
                "Open mode does not add risk gates for scoped target-facing execution; evidence claims are still judged strictly.",
                "Failure should trigger alternate tool/profile/hypothesis attempts before stopping, while preserving evidence trail.",
            ),
            usage_policy=(
                "Open-mode Stage 2 names no tool-group restriction: every registry group is inside the envelope, and only the "
                "operator's RoE can put a group out of bounds. Do not restrict hypothesis generation or tool substitution; reserve "
                "hard stops for scope/target drift, evidence discipline, secret redaction, timeout, and audit boundaries."
            ),
        )
    if risk_mode is RiskMode.SAFE_MODE:
        return AgentSafetyPolicy(
            risk_mode=risk_mode,
            allowed_tool_groups=(
                "service_recheck",
                "safe_validation",
                "custom_probe",
                # §10 decision 1/4 (non-executing planner + registered
                # identities are safe in every mode).
                "credential_planning",
                "test_identity",
                "knowledge_lookup",
                "skill_lookup",
                "external_mcp",
            ),
            blocked_tool_groups=("off_scope_targeting", "mass_spray", "credential_attack", "impact_test", "destructive_action"),
            human_gate_points=("stage2_handoff", "checkpoint_resume"),
            evidence_requirements=(
                "A command attempt is not success unless current callback, readback, or before/after evidence proves it.",
                "Safe mode is for scoped reconnaissance and non-destructive validation; switch mode before target control or impact execution.",
                "Failure must be categorized by output, dependency, environment, or policy gate before retrying.",
            ),
            usage_policy=(
                "Safe-mode Stage 2 keeps execution non-destructive and evidence-first. Tool capabilities remain visible to the Agent, "
                "but execution that would become credential attack, target control, or impact should be proposed as a mode-change decision."
            ),
        )
    return AgentSafetyPolicy(
        risk_mode=risk_mode,
        # Manual review is about *who approves*, not about which capabilities exist, so the
        # group envelope is the same unrestricted one open mode uses and the approval
        # machinery does the gating.  It used to name 11 groups and block ``mass_spray``
        # outright -- a prohibition no RoE asked for -- while safe_mode (the stricter mode)
        # allow-listed ``credential_planning`` and ``test_identity`` that manual_review did
        # not, so ``manual >= safe`` was false in both directions (measured 2026-09-21).
        allowed_tool_groups=(),
        blocked_tool_groups=("off_scope_targeting",),
        human_gate_points=("stage2_handoff", "high_risk_action_approval", "checkpoint_resume"),
        evidence_requirements=(
            "A command attempt is not success unless current callback, readback, or before/after evidence proves it.",
            "High-risk actions must pause for user approval before execution.",
            "Failure must be categorized by output, dependency, environment, or policy gate before retrying.",
        ),
        usage_policy=(
            "Stage 2 runs on approved Stage2-ready targets with explicit handoff: Web/domain targets use Web assessment coverage, "
            "while explicit IP/service targets may use direct Host review. High-risk actions stay serial and evidence-first."
        ),
    )


__all__ = ['_build_agent_safety_policy']
