import type { ActionRequest } from "../types";

export type ProductLocalizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

export type ActionRequestPresentation = {
  title: string;
  description: string;
  gateLabel: string;
  riskLabel: string;
  approveLabel: string;
  rejectLabel: string;
  cancelLabel: string;
  details: Array<{ label: string; value: string }>;
};

type GateCopy = {
  title: string;
  description: string;
  gateLabel: string;
  approveLabel?: string;
};

const GATE_COPY: Record<string, GateCopy> = {
  tool_execution: {
    title: "action.gate.tool.title",
    description: "action.gate.tool.description",
    gateLabel: "action.gate.tool.label",
    approveLabel: "action.gate.tool.approve",
  },
  scope_confirmation: {
    title: "action.gate.scope.title",
    description: "action.gate.scope.description",
    gateLabel: "action.gate.scope.label",
  },
  asset_approval: {
    title: "action.gate.assets.title",
    description: "action.gate.assets.description",
    gateLabel: "action.gate.assets.label",
    approveLabel: "action.gate.assets.approve",
  },
  scope_amendment: {
    title: "action.gate.scopeAmendment.title",
    description: "action.gate.scopeAmendment.description",
    gateLabel: "action.gate.scopeAmendment.label",
    approveLabel: "action.gate.scopeAmendment.approve",
  },
  target_selection: {
    title: "action.gate.targets.title",
    description: "action.gate.targets.description",
    gateLabel: "action.gate.targets.label",
    approveLabel: "action.gate.targets.approve",
  },
  host_runtime_start: {
    title: "action.gate.hostStart.title",
    description: "action.gate.hostStart.description",
    gateLabel: "action.gate.hostStart.label",
    approveLabel: "action.gate.hostStart.approve",
  },
  high_risk_action: {
    title: "action.gate.highRisk.title",
    description: "action.gate.highRisk.description",
    gateLabel: "action.gate.highRisk.label",
    approveLabel: "action.gate.highRisk.approve",
  },
  l4_control_validation: {
    title: "action.gate.l4.title",
    description: "action.gate.l4.description",
    gateLabel: "action.gate.l4.label",
    approveLabel: "action.gate.l4.approve",
  },
  l5_impact_validation: {
    title: "action.gate.l5.title",
    description: "action.gate.l5.description",
    gateLabel: "action.gate.l5.label",
    approveLabel: "action.gate.l5.approve",
  },
  resume_or_fork: {
    title: "action.gate.resume.title",
    description: "action.gate.resume.description",
    gateLabel: "action.gate.resume.label",
    approveLabel: "action.gate.resume.approve",
  },
  host_checkpoint_resume: {
    title: "action.gate.resume.title",
    description: "action.gate.resume.description",
    gateLabel: "action.gate.resume.label",
    approveLabel: "action.gate.resume.approve",
  },
  evidence_claim_review: {
    title: "action.gate.evidence.title",
    description: "action.gate.evidence.description",
    gateLabel: "action.gate.evidence.label",
    approveLabel: "action.gate.evidence.approve",
  },
  skill_publication: {
    title: "action.gate.skillPublication.title",
    description: "action.gate.skillPublication.description",
    gateLabel: "action.gate.skillPublication.label",
    approveLabel: "action.gate.skillPublication.approve",
  },
};

const GATE_TYPE_ALIASES: Record<string, string> = {
  host_start: "host_runtime_start",
  host_agent_start: "host_runtime_start",
  host_execution_start: "host_runtime_start",
  checkpoint_resume: "host_checkpoint_resume",
  host_resume_or_fork: "host_checkpoint_resume",
  publish_skill: "skill_publication",
  skill_publish: "skill_publication",
};

export function actionRequestPresentation(request: ActionRequest, L: ProductLocalizer): ActionRequestPresentation {
  const gateType = normalizeGateType(request.gate_type);
  const copy = GATE_COPY[gateType];
  return {
    title: copy ? L(copy.title) : request.title || L("action.gate.fallback.title"),
    description: gateDescription(request, gateType, copy, L),
    gateLabel: copy ? L(copy.gateLabel) : L("action.gate.fallback.label"),
    riskLabel: riskPresentation(request.risk, L),
    approveLabel: request.status === "failed"
      ? L("generated.retryAndContinue")
      : copy?.approveLabel
        ? L(copy.approveLabel)
        : L("generated.approveAndContinue"),
    rejectLabel: L("generated.rejectAndReplan"),
    cancelLabel: L("generated.cancelRequest"),
    details: gateDetails(request, gateType, L),
  };
}

function normalizeGateType(gateType: string): string {
  const normalized = String(gateType || "").trim().toLowerCase();
  return GATE_TYPE_ALIASES[normalized] || normalized;
}

function gateDescription(
  request: ActionRequest,
  gateType: string,
  copy: GateCopy | undefined,
  L: ProductLocalizer,
): string {
  const target = actionTargetLabel(request);
  if (gateType === "host_runtime_start" && target) {
    return L("action.gate.hostStart.descriptionTarget", { target });
  }
  const checkpoint = checkpointLabel(request);
  if ((gateType === "host_checkpoint_resume" || gateType === "resume_or_fork") && checkpoint) {
    return L("action.gate.resume.descriptionCheckpoint", { checkpoint });
  }
  const skills = skillLabels(request);
  if (gateType === "skill_publication" && skills.length) {
    return L("action.gate.skillPublication.descriptionSkills", { skills: skills.join(", ") });
  }
  if (copy) return L(copy.description);
  return request.proposed_action || L("action.gate.fallback.description");
}

function gateDetails(
  request: ActionRequest,
  gateType: string,
  L: ProductLocalizer,
): Array<{ label: string; value: string }> {
  const details: Array<{ label: string; value: string }> = [];
  const target = actionTargetLabel(request);
  if (target) details.push({ label: L("action.gate.detail.target"), value: target });

  if (gateType === "host_runtime_start") {
    if (request.host_run_id) {
      details.push({ label: L("action.gate.detail.hostRun"), value: request.host_run_id });
    }
    details.push({
      label: L("action.gate.detail.afterApproval"),
      value: L("action.gate.hostStart.afterApproval"),
    });
  }

  if (gateType === "asset_approval") {
    const resume = request.resume_payload as Record<string, unknown> | undefined;
    const candidates = Array.isArray(resume?.candidate_asset_ids) ? resume.candidate_asset_ids.length : 0;
    if (candidates) {
      details.push({ label: L("action.gate.detail.candidates"), value: String(candidates) });
    }
    details.push({
      label: L("action.gate.detail.afterApproval"),
      value: L("action.gate.assets.afterApproval"),
    });
  }

  if (gateType === "scope_amendment") {
    const resume = request.resume_payload as Record<string, unknown> | undefined;
    const scopeRoots = Array.isArray(resume?.scope_roots) ? resume.scope_roots.map(String) : [];
    if (scopeRoots.length) {
      details.push({
        label: L("action.gate.detail.scopeRoots"),
        value: scopeRoots.join(", "),
      });
    }
    const candidates = Array.isArray(resume?.candidate_asset_ids) ? resume.candidate_asset_ids.length : 0;
    if (candidates) {
      details.push({ label: L("action.gate.detail.candidates"), value: String(candidates) });
    }
    details.push({
      label: L("action.gate.detail.afterApproval"),
      value: L("action.gate.scopeAmendment.afterApproval"),
    });
  }

  if (gateType === "host_checkpoint_resume" || gateType === "resume_or_fork") {
    const checkpoint = checkpointLabel(request);
    if (checkpoint) details.push({ label: L("action.gate.detail.checkpoint"), value: checkpoint });
    details.push({
      label: L("action.gate.detail.afterApproval"),
      value: L("action.gate.resume.afterApproval"),
    });
  }

  if (gateType === "skill_publication") {
    const skills = skillLabels(request);
    if (skills.length) details.push({ label: L("action.gate.detail.skill"), value: skills.join(", ") });
    details.push({
      label: L("action.gate.detail.afterApproval"),
      value: L("action.gate.skillPublication.afterApproval"),
    });
  }
  return details;
}

function actionTargetLabel(request: ActionRequest): string {
  const target = request.target;
  if (!target) return "";
  if (target.url) return target.url;
  const host = target.domain || target.ip || "";
  const port = target.port ? `:${target.port}` : "";
  const service = target.service ? ` (${target.service})` : "";
  return host ? `${host}${port}${service}` : target.asset_id || "";
}

function checkpointLabel(request: ActionRequest): string {
  const payloads = [request.last_requested_resume_payload, request.resume_payload];
  const keys = ["checkpoint_id", "resume_from_checkpoint_id", "source_checkpoint_id", "checkpoint"];
  for (const payload of payloads) {
    for (const key of keys) {
      const value = payload?.[key];
      if (typeof value === "string" && value.trim()) return value.trim();
    }
  }
  return "";
}

function skillLabels(request: ActionRequest): string[] {
  const payloads = [request.last_requested_resume_payload, request.resume_payload];
  const values: string[] = [];
  for (const payload of payloads) {
    for (const key of ["skill_name", "draft_name"]) {
      const value = payload?.[key];
      if (typeof value === "string" && value.trim()) values.push(value.trim());
    }
    const refs = payload?.skill_refs;
    if (Array.isArray(refs)) {
      refs.forEach((value) => {
        if (typeof value === "string" && value.trim()) values.push(value.trim());
      });
    }
  }
  return [...new Set(values)];
}

export function riskPresentation(risk: string | null | undefined, L: ProductLocalizer): string {
  const labels: Record<string, string> = {
    low: "generated.lowRisk",
    medium: "generated.mediumRisk",
    high: "generated.highRisk",
    operator_gate: "generated.reviewRequired",
    high_risk_gate: "generated.highRiskReview",
  };
  const label = labels[risk || ""];
  return label ? L(label) : L("generated.reviewRequired");
}
