import type { AgentConversationSummary, ConversationRecord, Mission } from "../types";
import { STAGE_SEPARATOR, isStagePrefixToken, stagePrefixForMissionType } from "./stage-labels";

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

export function missionProductTitle(mission: Mission, L: Localizer): string {
  const target = canonicalTarget(mission.title);
  // The stage prefix is a fixed, non-localized name (see stage-labels.ts).
  return `${stagePrefixForMissionType(mission.mission_type)}${STAGE_SEPARATOR}${target}`;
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
      : `${stagePrefixForMissionType("host_pentest")}${STAGE_SEPARATOR}${target}`;
  }
  return conversation.is_branch
    ? L("generated.surfaceBranch", { value1: branchOrdinal, value2: target })
    : `${stagePrefixForMissionType(conversation.mission_type)}${STAGE_SEPARATOR}${target}`;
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
      : `${stagePrefixForMissionType("host_pentest")}${STAGE_SEPARATOR}${target}`;
  }
  return isBranch
    ? L("generated.surfaceBranch", { value1: branchOrdinal, value2: target })
    : `${stagePrefixForMissionType(mission.mission_type)}${STAGE_SEPARATOR}${target}`;
}

export function canonicalTarget(title: string | null | undefined): string {
  const raw = String(title || "").trim();
  if (!raw) return "Agent";
  const parts = raw
    .split("·")
    .map((item) => item.trim())
    .filter(Boolean)
    // Strip the stage/project prefix in any of the spellings this platform has
    // ever stored, so an old conversation title still renders as target-only.
    .filter((item) => !isStagePrefixToken(item));
  // A stored title often reads "<intent> · <target>" (e.g. "Web 攻击面评估 ·
  // http://host:port/").  Once the intent is already carried by the product
  // prefix, showing it again reads as noise, so prefer the concrete target when
  // one is present.
  const concrete = parts.find((item) =>
    /^(https?:\/\/|\d{1,3}(\.\d{1,3}){3}|[a-z0-9-]+(\.[a-z0-9-]+)+)/i.test(item),
  );
  return concrete || parts.join(" · ") || raw;
}
