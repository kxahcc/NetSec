/**
 * Display-only normalisation for generated report markdown.
 *
 * The report writer emits contract-shaped tables (`mission_id`, `snapshot_id`,
 * `evidence_web_surface_…`).  Operators read the report, not the contract, so
 * the view layer translates the known machine headers and replaces internal
 * identifiers with human tokens.  The underlying document is untouched.
 */
export type ReportLocalizer = (key: string, params?: Record<string, string | number | boolean>) => string;

const HEADER_LABELS: Record<string, string> = {
  mission_id: "report.head.missionId",
  mission_type: "report.head.missionType",
  title: "report.head.title",
  report_status: "report.head.reportStatus",
  report_id: "report.head.reportId",
  report_revision: "report.head.reportRevision",
  snapshot_id: "report.head.snapshotId",
  allowed_roots: "report.head.allowedRoots",
  risk_mode: "report.head.riskMode",
  denied_patterns: "report.head.deniedPatterns",
  credential_ref_count: "report.head.credentialRefCount",
  created_at: "report.head.createdAt",
  asset_id: "report.head.assetId",
  type: "report.head.type",
  value: "report.head.value",
  status: "report.head.status",
  source_count: "report.head.sourceCount",
  observed_at: "report.head.observedAt",
};

const ID_TOKENS: Array<[RegExp, string]> = [
  [/evidence_[a-z0-9_]{6,}/gi, "report.mask.evidence"],
  [/reportdoc_[a-z0-9_:]+/gi, "report.mask.report"],
  [/\brpt_[a-z0-9_]+/gi, "report.mask.report"],
  [/ev_tool_[a-z0-9_]{4,}/gi, "report.mask.evidence"],
  [/mission_[a-z0-9_]{6,}/gi, "report.mask.mission"],
  [/scope_[a-z0-9_]{6,}/gi, "report.mask.snapshot"],
  [/asset_(url|subdomain|ip|host)_[a-z0-9_]{4,}/gi, "report.mask.asset"],
  [/host_asset_[a-z0-9_]{6,}/gi, "report.mask.run"],
  [/host_run_[a-z0-9_]{6,}/gi, "report.mask.run"],
  [/graph_run_[a-z0-9_]{6,}/gi, "report.mask.run"],
  [/sha256:[0-9a-f]{16,}/gi, "report.mask.checksum"],
  [/\b[0-9a-f]{40,}\b/gi, "report.mask.checksum"],
  [/task\.[a-z0-9_.]{8,}/gi, "report.mask.task"],
  [/operator\.[a-z0-9_.]{8,}/gi, "report.mask.task"],
  [/toolenv_[a-z0-9_]{4,}/gi, "report.mask.evidence"],
  [/\beng_[a-z0-9_]{6,}/gi, "report.mask.engagement"],
];

/** English contract enums that leak into the Chinese report prose. */
const VALUE_REPLACEMENTS: Array<[RegExp, string]> = [
  [/\bconfirmed\b/gi, "report.value.confirmed"],
  [/\bunresolved\b/gi, "report.value.unresolved"],
  [/\brefuted\b/gi, "report.value.refuted"],
];

function headerize(value: string, L: ReportLocalizer): string {
  const key = value.trim().toLowerCase();
  const labelKey = HEADER_LABELS[key];
  if (labelKey) return L(labelKey);
  if (/^[a-z0-9]+(?:_[a-z0-9]+)+$/.test(key)) return key.replace(/_/g, " ");
  return value;
}

/**
 * Turn the report's own evidence citations into links the console can follow.
 *
 * The numbers in the document and the numbers in the evidence browser are the same space
 * (the backend publishes one `evidence_number_map`), so "Evidence 3" can be opened rather
 * than retyped.  Code spans and fenced blocks are left alone -- an id quoted inside
 * backticks is a value, not a citation -- and a citation already inside a link is not
 * wrapped twice.
 */
const _CODE_OR_TEXT = /(```[\s\S]*?```|`[^`]*`)/g;
// `\b` is a word boundary over ASCII word characters, so it never fires before 证据 -- the
// Chinese citation was left as plain text while the English one became a link.  Anchor on
// "not a word character and not an opening bracket" instead.
const _EVIDENCE_CITATION = /(?<![\w[])(Evidence|证据)\s+(\d+)\b/g;

export function linkEvidenceCitations(markdown: string): string {
  return String(markdown || "")
    .split(_CODE_OR_TEXT)
    .map((segment, index) =>
      index % 2 === 1
        ? segment
        : segment.replace(
            _EVIDENCE_CITATION,
            (match, label: string, number: string) => `[${label} ${number}](#evidence-${number})`,
          ),
    )
    .join("");
}

/** The citation number behind an in-document evidence link, or null for any other href. */
export function evidenceCitationNumber(href: string | undefined): number | null {
  const match = /^#evidence-(\d+)$/.exec(String(href || ""));
  if (!match) return null;
  const number = Number(match[1]);
  return Number.isFinite(number) && number > 0 ? number : null;
}

export function normalizeReportMarkdown(markdown: string, L: ReportLocalizer): string {
  const source = String(markdown || "");
  if (!source) return "";
  const lines = source.split("\n");
  const out = lines.map((line) => {
    let text = line;
    // Localize machine headers row: | mission_id | mission_type | … |
    if (/^\s*\|/.test(text)) {
      const cells = text.split("|");
      if (cells.length > 2 && cells.slice(1, -1).some((cell) => /^[a-z0-9]+(?:_[a-z0-9]+)+$/.test(cell.trim()))) {
        text = cells
          .map((cell, index) => (index === 0 || index === cells.length - 1 ? cell : ` ${headerize(cell, L)} `))
          .join("|");
      }
    }
    for (const [pattern, key] of ID_TOKENS) {
      text = text.replace(pattern, () => L(key));
    }
    for (const [pattern, key] of VALUE_REPLACEMENTS) {
      text = text.replace(pattern, () => L(key));
    }
    return text;
  });
  // Report Writer appends this machine-readable assertion for acceptance.
  // ReactMarkdown treats an HTML comment as visible text unless rehype-raw is
  // enabled, so strip it from the rendered view while leaving the export and
  // validation markdown untouched.
  return out.join("\n").replace(/<!--\s*coverage:[\s\S]*?-->/gi, "").trimEnd();
}
