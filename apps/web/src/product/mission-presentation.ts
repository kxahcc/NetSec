import type { AgentConversationSummary, ConversationRecord, Mission } from "../types";

type Localizer = (zh: string, en: string) => string;

export function missionProductTitle(mission: Mission, L: Localizer): string {
  const target = canonicalTarget(mission.title);
  if (mission.mission_type === "host_pentest") return `Host · ${target}`;
  return L(`${target} 外部攻击面`, `External surface · ${target}`);
}

export function missionProductObjective(mission: Mission, L: Localizer): string {
  const target = canonicalTarget(mission.title);
  if (mission.mission_type === "host_pentest") {
    return L(
      `围绕 ${target} 推进服务复核、漏洞假设、验证、Command Primitive 与证据闭环。`,
      `Advance service review, hypotheses, validation, Command Primitive and evidence for ${target}.`,
    );
  }
  return L(
    `发现并确认 ${target} 的外部资产、Web/API 攻击面与安全候选。`,
    `Discover and confirm the external assets, Web/API surface and security candidates for ${target}.`,
  );
}

export function conversationProductTitle(
  conversation: AgentConversationSummary,
  L: Localizer,
  branchOrdinal = 1,
): string {
  const target = canonicalTarget(conversation.title);
  if (conversation.mission_type === "host_pentest") {
    return conversation.is_branch
      ? L(`Host 分支 ${branchOrdinal} · ${target}`, `Host branch ${branchOrdinal} · ${target}`)
      : `Host · ${target}`;
  }
  return conversation.is_branch
    ? L(`攻击面分支 ${branchOrdinal} · ${target}`, `Surface branch ${branchOrdinal} · ${target}`)
    : L(`${target} 外部攻击面`, `External surface · ${target}`);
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
      ? L(`Host 分支 ${branchOrdinal} · ${target}`, `Host branch ${branchOrdinal} · ${target}`)
      : `Host · ${target}`;
  }
  return isBranch
    ? L(`攻击面分支 ${branchOrdinal} · ${target}`, `Surface branch ${branchOrdinal} · ${target}`)
    : L(`${target} 外部攻击面`, `External surface · ${target}`);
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
