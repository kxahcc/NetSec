/**
 * Why the intake recognised a target.
 *
 * The planner and the intake router write the reason on each target they produce, and the
 * console shows it next to the plan -- so it is the operator's copy, not the run's record.  The
 * producers keep writing their sentence (the same value also travels with the plan into the
 * run), and this is the one place that says it in the reader's language; a reason the table does
 * not know is shown as it stands, because then it is the model's own words.
 *
 * `tests/guard/test_the_intake_notes_are_named.py` compares the table against the sentences the
 * producers write, in both directions.
 */

const INTAKE_NOTE_KEYS: Record<string, string> = {
  "explicit url in operator request.": "intake.note.explicitUrl",
  "url was explicitly supplied by the operator.": "intake.note.explicitUrl",
  "url included explicit port.": "intake.note.urlPort",
  "port was supplied as part of a url.": "intake.note.urlPort",
  "explicit ip address in operator request.": "intake.note.explicitIp",
  "ip address was explicitly supplied.": "intake.note.explicitIp",
  "domain-like target in operator request.": "intake.note.domainToken",
  "domain-like token was extracted from the request.": "intake.note.domainToken",
  "port appeared adjacent to host/ip target.": "intake.note.hostPort",
  "port was supplied near a host/ip target.": "intake.note.hostPort",
  "cidr notation was explicitly supplied.": "intake.note.explicitCidr",
  "asn notation was explicitly supplied.": "intake.note.explicitAsn",
  "target hint returned by llm-first intake router.": "intake.note.routerHint",
};

/** The words for one intake note, or the value as it stands. */
export function intakeNoteLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").trim().toLowerCase().replace(/\s+/g, " ");
  const key = INTAKE_NOTE_KEYS[normalized];
  return key ? L(key) : String(value || "");
}
