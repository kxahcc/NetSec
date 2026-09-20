/**
 * One way to write a count.
 *
 * The same fact appeared two ways on one page (measured 2026-09-21): the deep-test overview
 * row printed the run's total token count as `1563914`, while the panel directly below it
 * printed `1,563,914` -- antd's `Statistic` groups digits and the row did not.  Grouping is a
 * property of the console, not of whoever is reading it, so it is decided once here; the
 * digits read the same way in every language, like the console's one timestamp format.
 *
 * `scripts/check-number-format.mjs` fails the build on a `toLocaleString` call outside this
 * module, which is what kept the two formats alive.
 */

export function formatCount(value: unknown): string {
  const number =
    typeof value === "number" ? value : Number(String(value ?? "").trim() || "NaN");
  if (!Number.isFinite(number)) return "-";
  return number.toLocaleString("en-US");
}

/**
 * A fraction of a whole, written as a percentage.
 *
 * The platform publishes rates as fractions (`artifact_read_resolvable_ratio: 1.0`), and the
 * readings panel printed them with the same code path as its counts: measured 2026-09-21,
 * "读取可解析率 1" sat directly beside "读取成功 4" and "读取失败 0" -- a 100% success rate
 * that reads as one read.  A rate is not a count and must not be written like one.
 */
export function formatPercent(value: unknown, fractionDigits = 1): string {
  const number =
    typeof value === "number" ? value : Number(String(value ?? "").trim() || "NaN");
  if (!Number.isFinite(number)) return "-";
  const percent = number * 100;
  const rounded = Number.isInteger(percent) ? percent : Number(percent.toFixed(fractionDigits));
  return `${formatCount(rounded)}%`;
}
