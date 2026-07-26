import type { AgentConversationSummary, ConversationRecord, Mission } from "../types";

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

export function missionProductTitle(mission: Mission, L: Localizer): string {
  const target = canonicalTarget(mission.title);
  if (mission.mission_type === "host_pentest") return `Host · ${target}`;
  return L("generated.externalSurface", { value1: target });
}

export function missionProductObjective(mission: Mission, L: Localizer): string {
  const target = canonicalTarget(mission.title);
  if (mission.mission_type === "host_pentest") {
    return L("generated.advanceServiceReviewHypothesesValidationCommandPrimitiveAndEvidenceFor", { value1: target });
  }
  return L("generated.discoverAndConfirmTheExternalAssetsWebApiSurfaceAndSecurityCandidates", { value1: target });
}

export function conversationProductTitle(
  conversation: AgentConversationSummary,
  L: Localizer,
  branchOrdinal = 1,
): string {
  const target = canonicalTarget(conversation.title);
  if (conversation.mission_type === "host_pentest") {
    return conversation.is_branch
      ? L("generated.hostBranch", { value1: branchOrdinal, value2: target })
      : `Host · ${target}`;
  }
  return conversation.is_branch
    ? L("generated.surfaceBranch", { value1: branchOrdinal, value2: target })
    : L("generated.externalSurface", { value1: target });
}

export function conversationRecordProductTitle(
  conversation: ConversationRecord,
  mission: Mission,
  L: Localizer,
  branchOrdinal = 1,
): string {
  const target = canonicalTarget(mission.title || conversation.title);
  const isBranch = conversation.conversation_type === "branch";
  if (mission.mission_type === "host_pentest") {
    return isBranch
      ? L("generated.hostBranch", { value1: branchOrdinal, value2: target })
      : `Host · ${target}`;
  }
  return isBranch
    ? L("generated.surfaceBranch", { value1: branchOrdinal, value2: target })
    : L("generated.externalSurface", { value1: target });
}

export function canonicalTarget(title: string | null | undefined): string {
  const raw = String(title || "").trim();
  if (!raw) return "Agent";
  const parts = raw
    .split("·")
    .map((item) => item.trim())
    .filter(Boolean)
    .filter((item) => !/^(host|asm|branch|fork)$/i.test(item));
  return parts.join(" · ") || raw;
}
