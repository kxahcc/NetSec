/**
 * The pipeline stages, named once.
 *
 * The console used to name the same two stages differently on different pages
 * ("ASM" in the task-centre filter, "测绘"/"Mapping" in conversation titles,
 * "资产与 Web"/"Assets & Web" in the journey, "测绘报告" in the report header),
 * which made an operator wonder whether they were looking at the same thing.
 *
 * Two rules keep it consistent:
 *
 * 1. There is exactly one list of prefixes, and it is **not localized** -- the
 *    stage names are proper nouns of the pipeline, so they read the same in
 *    every language.  Anything localized happens *after* the prefix.
 * 2. The prefix is fixed by the system and only the free-text part of a
 *    conversation/mission name can be edited, so a rename can never break the
 *    stage grouping or the filters.
 *
 * Naming: stage 1 is "Recon" (asset and attack-surface reconnaissance -- the
 * industry term for this phase), stage 2 is "Host" (deep testing against a
 * selected host), and "Proj" is the project scope that aggregates both.
 */

export const STAGE_PREFIX = {
  recon: "Recon",
  host: "Host",
  project: "Proj",
} as const;

export const STAGE_SEPARATOR = " · ";

/** Prefix tokens historically used in mission/conversation titles. */
const LEGACY_PREFIX_TOKENS = new Set(
  [
    STAGE_PREFIX.recon,
    STAGE_PREFIX.host,
    STAGE_PREFIX.project,
    "ASM",
    "Mapping",
    "Deep test",
    "Deep Test",
    "Reconnaissance",
    "branch",
    "fork",
    "测绘",
    "深测",
    "攻击面测绘",
    "资产攻击面识别",
  ].map((token) => token.trim().toLowerCase()),
);

export function isStagePrefixToken(value: string | null | undefined): boolean {
  return LEGACY_PREFIX_TOKENS.has(String(value || "").trim().toLowerCase());
}

export function stagePrefixForMissionType(missionType: string | null | undefined): string {
  return String(missionType || "").trim() === "host_pentest" ? STAGE_PREFIX.host : STAGE_PREFIX.recon;
}

/** `Recon · target` / `Host · target` for a mission or conversation. */
export function stageTitle(missionType: string | null | undefined, target: string): string {
  return `${stagePrefixForMissionType(missionType)}${STAGE_SEPARATOR}${target}`;
}

/**
 * Prefix a stored mission/conversation title exactly once.
 *
 * Stored titles already carry their prefix (the backend writes
 * `Recon · <target>`), while some callers add one for display; prefixing
 * blindly produced `Host · Host · <target>` in every project/sub-item
 * selector.  Stripping first makes the operation idempotent.
 */
export function withStagePrefix(
  missionType: string | null | undefined,
  title: string | null | undefined,
): string {
  const rest = stripStagePrefix(title);
  return `${stagePrefixForMissionType(missionType)}${STAGE_SEPARATOR}${rest}`;
}

/** Split `Recon · name` into its fixed prefix and its editable remainder. */
export function splitStageTitle(value: string | null | undefined): { prefix: string; rest: string } {
  const raw = String(value || "").trim();
  const parts = raw.split("·");
  if (parts.length > 1 && isStagePrefixToken(parts[0])) {
    return { prefix: parts[0].trim(), rest: parts.slice(1).join("·").trim() };
  }
  return { prefix: "", rest: raw };
}

/** Drop any stage/project prefix from a stored title. */
export function stripStagePrefix(value: string | null | undefined): string {
  return splitStageTitle(value).rest;
}
