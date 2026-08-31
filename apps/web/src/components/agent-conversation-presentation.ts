import type { AgentToolLoopTurnRecord } from "../types";

export interface AgentTurnPresentation {
  narrative: string;
  thinking: string;
  intent: string;
  toolCalls: Record<string, unknown>[];
  evidence: Record<string, unknown>[];
  repairs: string[];
  nextAction: string;
  failureAttribution: Record<string, unknown>;
  rawPayload: string | undefined;
}

function clean(value: unknown): string {
  return String(value ?? "").replace(/\s+/g, " ").trim();
}

function normalizeJsonText(value: unknown): string {
  return String(value ?? "")
    .replace(/\\_/g, "_")
    .replace(/\\"/g, '"')
    .replace(/\\\\/g, "\\")
    .trim();
}

function parseObject(value: string): Record<string, unknown> | null {
  if (!value) return null;
  try {
    const parsed = JSON.parse(value) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? parsed as Record<string, unknown>
      : null;
  } catch {
    return null;
  }
}

function parseCandidate(value: unknown): { narrative: string; payload: Record<string, unknown> | null } {
  const text = normalizeJsonText(value);
  if (!text) return { narrative: "", payload: null };

  const fenced = /^```(?:json)?\s*([\s\S]*?)\s*```$/i.exec(text);
  const fencedBody = fenced?.[1]?.trim() || "";
  const whole = parseObject(fencedBody || text);
  if (whole) return { narrative: "", payload: whole };

  const start = text.indexOf("{");
  const end = text.lastIndexOf("}");
  if (start >= 0 && end > start) {
    const embedded = parseObject(text.slice(start, end + 1));
    if (embedded) {
      return { narrative: clean(text.slice(0, start)), payload: embedded };
    }
    // Even when the embedded object cannot be parsed, never leak the JSON tail
    // or fenced code markers into the user-facing narrative.
    const narrative = clean(
      text
        .slice(0, start)
        .replace(/```(?:json)?/gi, "")
        .replace(/^\s*(?:json)\s*$/i, "")
    );
    return { narrative, payload: null };
  }
  return { narrative: text, payload: null };
}

function unescapeJsonString(value: string): string {
  return value
    .replace(/\\n/g, "\n")
    .replace(/\\t/g, "\t")
    .replace(/\\r/g, "\r")
    .replace(/\\"/g, '"')
    .replace(/\\_/g, "_")
    .replace(/\\\\/g, "\\");
}

function extractJsonField(value: unknown, keys: string[]): string {
  const text = String(value ?? "");
  for (const key of keys) {
    const pattern = new RegExp(`"${key}"\\s*:\\s*"((?:\\\\.|[^"\\\\])*)"`, "i");
    const match = pattern.exec(text);
    if (match) {
      const extracted = unescapeJsonString(match[1]);
      if (extracted.trim()) return extracted.trim();
    }
  }
  return "";
}

function firstString(payload: Record<string, unknown> | null, keys: string[]): string {
  if (!payload) return "";
  for (const key of keys) {
    const value = clean(payload[key]);
    if (value) return value;
  }
  return "";
}

function contentText(content: unknown): string {
  if (typeof content === "string") return clean(content);
  if (Array.isArray(content)) {
    return content
      .map((part) => {
        if (typeof part === "string") return clean(part);
        if (part && typeof part === "object") {
          const record = part as Record<string, unknown>;
          if (typeof record.text === "string" && clean(record.text)) return clean(record.text);
          if (typeof record.content === "string" && clean(record.content)) return clean(record.content);
        }
        return "";
      })
      .filter(Boolean)
      .join("\n");
  }
  if (content && typeof content === "object") {
    const record = content as Record<string, unknown>;
    if (typeof record.text === "string") return clean(record.text);
    if (typeof record.content === "string") return clean(record.content);
  }
  return "";
}

function objectArray(value: unknown): Record<string, unknown>[] {
  if (!Array.isArray(value)) return [];
  return value
    .map((item) => typeof item === "string" ? { tool: item, status: "completed" } : item)
    .filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === "object");
}

function stringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .map((item) => {
      if (typeof item === "string") return clean(item);
      if (item && typeof item === "object") {
        const record = item as Record<string, unknown>;
        const action = clean(record.action);
        const target = clean(record.target);
        return action && target ? `${action}: ${target}` : action || JSON.stringify(record);
      }
      return clean(item);
    })
    .filter(Boolean);
}

function firstObject(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : {};
}

function dedupeStrings(values: string[]): string[] {
  return Array.from(new Set(values.filter(Boolean)));
}

export function normalizeAgentTurnPresentation(turn: AgentToolLoopTurnRecord): AgentTurnPresentation {
  const rawCandidates = [
    turn.summary,
    turn.thought_summary,
    turn.chosen_action,
    contentText(turn.llm_message?.content),
  ];

  let narrative = "";
  let thinking = "";
  let intent = clean(turn.chosen_action);
  let toolCalls = objectArray(turn.tool_calls);
  let evidence = objectArray(turn.evidence_judgements);
  let repairs = stringArray(turn.repair_actions);
  let nextAction = clean(turn.next_action);
  let failureAttribution = firstObject(turn.failure_attribution);

  const narrativeParts: string[] = [];
  const thinkingParts: string[] = [];
  let parsedAny = false;

  for (const candidate of rawCandidates) {
    const { narrative: candidateNarrative, payload } = parseCandidate(candidate);
    if (candidateNarrative) narrativeParts.push(candidateNarrative);
    if (payload) {
      parsedAny = true;
      if (!thinking) thinking = firstString(payload, ["thought_summary", "summary"]);
      if (!intent) intent = firstString(payload, ["chosen_action"]);
      if (!toolCalls.length) toolCalls = objectArray(payload.tool_calls);
      if (!evidence.length) evidence = objectArray(payload.evidence_judgements || payload.judgements);
      if (!repairs.length) repairs = stringArray(payload.repair_actions);
      if (!nextAction) nextAction = firstString(payload, ["next_action"]);
      if (!Object.keys(failureAttribution).length) failureAttribution = firstObject(payload.failure_attribution);
      continue;
    }
    // JSON that could not be parsed as a whole object is still too valuable
    // to suppress entirely: recover the human-readable thought/action fields
    // without leaking the raw JSON string into the card.
    const rawCandidate = clean(candidate);
    if (rawCandidate.startsWith("{") || rawCandidate.startsWith("```json")) {
      if (!thinking) thinking = extractJsonField(candidate, ["thought_summary", "summary"]);
      if (!intent) intent = extractJsonField(candidate, ["chosen_action"]);
      if (!nextAction) nextAction = extractJsonField(candidate, ["next_action"]);
      continue;
    }
    // A non-JSON plain text candidate is only treated as thinking when it
    // carries reasoning prose, not as narrative (narrative is the cleaned
    // pre-JSON prefix only). JSON-looking/fenced candidates are never shown
    // verbatim, so an unparseable thought_summary string cannot leak raw JSON.
    const plainCandidate = clean(candidate);
    if (
      !candidateNarrative &&
      plainCandidate &&
      !plainCandidate.startsWith("{") &&
      !plainCandidate.startsWith("```") &&
      /thought|reason|assess|evidence|action|next|route|verdict|impact|channel/i.test(plainCandidate)
    ) {
      thinkingParts.push(plainCandidate);
    }
  }

  narrative = dedupeStrings(narrativeParts).join("\n\n");
  if (!thinking) thinking = dedupeStrings(thinkingParts).join("\n\n");
  if (!narrative && !thinking && !parsedAny) narrative = clean(rawCandidates[0]);

  const hasStructuredContent = Boolean(
    narrative || thinking || intent || toolCalls.length || evidence.length || repairs.length || nextAction,
  );

  return {
    narrative,
    thinking,
    intent,
    toolCalls,
    evidence,
    repairs,
    nextAction,
    failureAttribution,
    rawPayload: hasStructuredContent ? undefined : rawCandidates[0] || undefined,
  };
}
