import type { Localizer } from "../i18n";

const NETWORK_ERROR_PATTERNS = [
  /failed to fetch/i,
  /load failed/i,
  /networkerror/i,
  /fetch failed/i,
  /econnrefused/i,
  /connection refused/i,
  /network request failed/i,
];

const TIMEOUT_ERROR_PATTERNS = [
  /timed?\s*out/i,
  /timeout/i,
  /aborterror/i,
];

export function userFacingErrorMessage(
  error: unknown,
  L: Localizer,
  fallback?: string,
): string {
  const raw = error instanceof Error ? error.message : String(error || "").trim();
  if (!raw) return fallback || L("r3.state.unknownError");
  if (NETWORK_ERROR_PATTERNS.some((pattern) => pattern.test(raw))) {
    return L("r3.state.networkError");
  }
  if (TIMEOUT_ERROR_PATTERNS.some((pattern) => pattern.test(raw))) {
    return L("r3.state.timeoutError");
  }
  return raw;
}
