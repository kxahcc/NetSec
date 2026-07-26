import type { Localizer } from "../i18n";

function translatedOrFallback(L: Localizer, key: string, fallback: string): string {
  const translated = L(key);
  return translated !== key ? translated : fallback;
}

export function useConsoleLabels(L: Localizer) {

  const riskModeLabel = (mode?: string | null) => {
    if (!mode || mode === "auto") {
      return L("riskMode.manual_review");
    }
    return translatedOrFallback(L, `riskMode.${mode}`, mode);
  };

  const intakeStartPhaseLabel = (phase?: string | null) => {
    const value = phase || "auto";
    return translatedOrFallback(L, `phase.${value}`, value.replace(/_/g, " "));
  };

  const shortStatusLabel = (value?: string | null) => {
    const status = value || "";
    const normalized = status === "warn" ? "warning" : status;
    return normalized
      ? translatedOrFallback(L, `settings.status.${normalized}`, status)
      : L("generated.unknown");
  };

  return {
    riskModeLabel,
    intakeStartPhaseLabel,
    shortStatusLabel,
  };
}
