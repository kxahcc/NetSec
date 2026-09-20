/**
 * One timestamp format for the whole console.
 *
 * Twelve date sites used the runtime's own locale-aware formatting with no locale argument, so
 * the *browser's* locale decided the rendering: a zh-CN console showed "9/20/2026, 11:29:26 AM"
 * beside Chinese copy (measured 2026-09-20 in the task centre), and the same instant appeared in
 * yet another style in the intelligence panel.  A security console wants one deterministic,
 * language-neutral form: local time as `YYYY-MM-DD HH:mm:ss`, and the raw value when it cannot
 * be parsed -- never a bare dash that hides a reading it does not understand.
 *
 * `scripts/check-time-format.mjs` fails the build on a locale-less runtime date call, so this
 * stays the only place the format is decided.
 */

function pad(value: number): string {
  return String(value).padStart(2, "0");
}

export function formatTimestamp(value: string | number | null | undefined): string {
  const raw = String(value || "").trim();
  if (!raw) return "-";
  const date = new Date(raw);
  if (Number.isNaN(date.getTime())) return raw.length > 24 ? `${raw.slice(0, 24)}…` : raw;
  return [
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`,
    `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`,
  ].join(" ");
}
