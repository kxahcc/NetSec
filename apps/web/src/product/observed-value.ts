/**
 * What a producer wrote vs. what the operator should read.
 *
 * Mapping results are written by models and by tools, so "we looked and found nothing" arrives
 * spelled in whatever way the writer chose: `None`, `none observed`, `n/a`, an empty string.
 * Every one of those is a *truthy string*, which is how a screen ends up telling a Chinese
 * operator "WAF: None" instead of "未检测到" -- the `|| fallback` next to it never fires.
 *
 * One list, one place, used by every surface that shows an observed value.
 */

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

/** Spellings that mean "the run looked and there is nothing to report". */
const NOTHING_OBSERVED = new Set([
  "",
  "-",
  "--",
  "none",
  "null",
  "n/a",
  "na",
  "unknown",
  "not detected",
  "none observed",
  "none_observed",
  "not observed",
  "no waf",
  "not present",
  "undefined",
]);

/** The value, or an empty string when there is nothing to report. */
export function observedText(value: unknown): string {
  const raw = String(value ?? "").trim();
  if (!raw) return "";
  return NOTHING_OBSERVED.has(raw.toLowerCase()) ? "" : raw;
}

/** The value for display: the observation, or the localised "nothing detected". */
export function observedLabel(value: unknown, L: Localizer): string {
  const observed = observedText(value);
  return observed || L("generated.technologyNotDetected");
}

/**
 * Prose written around a value ("CDN: none observed") gets the same treatment: every spelling
 * of "nothing observed" becomes the localised phrase instead of leaking English into a
 * sentence that is otherwise translated.
 */
export function replaceNothingObserved(text: unknown, L: Localizer, replacementKey: string): string {
  const raw = String(text ?? "");
  if (!raw) return raw;
  const spellings = [...NOTHING_OBSERVED]
    .filter((spelling) => spelling.length > 1)
    .sort((left, right) => right.length - left.length)
    .map((spelling) => spelling.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  if (!spellings.length) return raw;
  return raw.replace(new RegExp(spellings.join("|"), "gi"), L(replacementKey));
}
