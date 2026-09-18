/**
 * Artifact kinds, in words.
 *
 * The evidence panel and its summary printed the contract's own tokens ("raw_stdout 9",
 * "raw_stderr 7", "structured_json"), which name the platform's storage shape rather than what
 * the operator is looking at.  The vocabulary is `ToolArtifactKind`.
 */

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

const KIND_LABELS: Record<string, string> = {
  raw_stdout: "hostEvidence.kind.stdout",
  raw_stderr: "hostEvidence.kind.stderr",
  combined: "hostEvidence.kind.combined",
  structured_json: "hostEvidence.kind.structuredJson",
  screenshot: "hostEvidence.kind.screenshot",
  log: "hostEvidence.kind.log",
  checkpoint: "hostEvidence.kind.checkpoint",
  other: "hostEvidence.kind.other",
};

export function artifactKindLabel(kind: string | null | undefined, L: Localizer): string {
  const key = String(kind || "").trim().toLowerCase();
  if (!key) return L("hostEvidence.kind.other");
  const labelKey = KIND_LABELS[key];
  if (labelKey) return L(labelKey);
  // An unmapped kind is still shown as the producer spelled it, spaced out -- never dropped.
  return key.replace(/[_-]+/g, " ");
}
