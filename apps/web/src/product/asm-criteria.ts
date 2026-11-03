/**
 * The input locations the mapping-depth panel states a proof criterion for.
 *
 * `criteria_code` is the channel type the mapping module classified the unit as, so the
 * panel's copy table has to cover the vocabulary those codes come from -- not just the few
 * it happened to meet first.  Measured 2026-09-19 across 19 engagements: 12 distinct codes,
 * of which the panel had copy for **one** (`bounded_probe`); the other 11 fell back to the
 * generic "bounded probe" line, so 210 of 530 criteria rows said the wrong thing.
 *
 * This list is the single declaration of that vocabulary: the panel uses it to decide what
 * it can label, and `scripts/check-observed-values.mjs` fails the build when a code here has
 * no copy in one of the two locales.
 */
export const ASM_CRITERIA_CODES: readonly string[] = [
  "bounded_probe",
  "http",
  "path",
  "query_param",
  "form",
  "header",
  "cookie",
  "redirect_param",
  "upload",
  "file_download",
  "template_input",
  "api",
  "version_cve_match",
  "ownership_evidenced",
  "ownership_unproven",
  "ownership_not_applicable",
];

/** The criterion code the panel falls back to when a code has no copy of its own. */
export const ASM_CRITERIA_FALLBACK = "bounded_probe";
