/**
 * The reading surface (F56).
 *
 * The console used to show four hand-picked chips while the platform published
 * ~160 report metrics -- so the acceptance readings (accepted findings, per-class
 * coverage, tool-failure repairs, resource reads, platform limits, participation,
 * dialect, cost) were only visible through the API.  This renders the curated
 * ones with human labels, and keeps everything else reachable behind one fold so
 * nothing is hidden.
 *
 * Rules (enforced by scripts/check-reading-labels.mjs):
 *  - a curated key must have a label key present in BOTH locales;
 *  - a label never renders the raw metric key;
 *  - unknown keys are never dropped -- they go to the collapsed raw group.
 */
import { useMemo, useState } from "react";
import { Input, Table } from "antd";
import type { ColumnsType } from "antd/es/table";

import { AdvancedSection } from "./product-workspace";
import { useI18n } from "../i18n";
import { usePaging } from "../product/table-paging";
import { formatCount, formatPercent } from "../product/number-format";

type MetricValue = string | number | boolean;
type Metrics = Record<string, MetricValue>;

/**
 * What the page answers first.
 *
 * ~160 curated readings are grouped below, but the operator opens this page to ask one
 * question -- "what did this run actually conclude, and what is missing?" -- so the three
 * verdict counts and the named-gap count sit above the groups, each with the denominator it
 * belongs to (a rate without its denominator read as a count once; ledger C.151).
 */
const READING_SUMMARY = (
  values: Metrics,
): { key: string; labelKey: string; tone: string; ratio: string }[] => {
  const rows =
    Number(values.confirmed_finding_count || 0) +
    Number(values.candidate_finding_count || 0) +
    Number(values.unrated_row_count || 0);
  return [
    {
      key: "confirmed_finding_count",
      // The group tile keeps the full name ("报告里确认的发现数"); the strip is a sentence, so its
      // four labels are the short forms and read as one line.
      labelKey: "readings.summary.confirmed",
      tone: "ok",
      ratio: rows ? `${rows}` : "",
    },
    {
      key: "candidate_finding_count",
      labelKey: "readings.candidateFindingCount",
      tone: "warn",
      ratio: rows ? `${rows}` : "",
    },
    {
      key: "unrated_row_count",
      labelKey: "readings.unratedRowCount",
      tone: "neutral",
      ratio: rows ? `${rows}` : "",
    },
    {
      key: "input_untested_count",
      labelKey: "readings.inputUntestedCount",
      tone: "risk",
      ratio: values.input_discovered_count ? `${values.input_discovered_count}` : "",
    },
  ];
};

/** Curated reading key -> i18n label key.  Grouped below; one home for both. */
export const READING_LABEL_KEYS: Record<string, string> = {
  judgement_ledger_claim_count: "readings.judgementLedgerClaimCount",
  judgement_ledger_accepted_claim_count: "readings.judgementLedgerAcceptedClaimCount",
  ledger_accepted_finding_claim_count: "readings.ledgerAcceptedFindingClaimCount",
  evidence_judged_count: "readings.evidenceJudgedCount",
  evidence_accepted_count: "readings.evidenceAcceptedCount",
  confirmed_finding_count: "readings.confirmedFindingCount",
  candidate_finding_count: "readings.candidateFindingCount",
  channel_level_candidate_count: "readings.channelLevelCandidateCount",
  unrated_row_count: "readings.unratedRowCount",
  finding_confirmation_ratio: "readings.findingConfirmationRatio",
  input_discovered_count: "readings.inputDiscoveredCount",
  input_tested_count: "readings.inputTestedCount",
  input_untested_count: "readings.inputUntestedCount",
  input_untested_reason: "readings.inputUntestedReason",
  endpoint_unprobed_count: "readings.endpointUnprobedCount",
  class_coverage_class_count: "readings.classCoverageClassCount",
  class_coverage_unit_count: "readings.classCoverageUnitCount",
  class_coverage_with_accepted_claim: "readings.classCoverageWithAcceptedClaim",
  tool_call_count: "readings.toolCallCount",
  tool_call_failed_count: "readings.toolCallFailedCount",
  tool_failure_count: "readings.toolFailureCount",
  tool_failure_repaired_count: "readings.toolFailureRepairedCount",
  tool_failure_repeated_count: "readings.toolFailureRepeatedCount",
  tool_failure_no_retry_count: "readings.toolFailureNoRetryCount",
  tool_failure_class_mismatch_count: "readings.toolFailureClassMismatchCount",
  capability_gap_without_search_count: "readings.capabilityGapWithoutSearchCount",
  artifact_read_count: "readings.artifactReadCount",
  artifact_read_resolved_count: "readings.artifactReadResolvedCount",
  artifact_read_unresolved_count: "readings.artifactReadUnresolvedCount",
  artifact_read_resolvable_ratio: "readings.artifactReadResolvableRatio",
  dialect_rows_seen: "readings.dialectRowsSeen",
  dialect_rows_illegal: "readings.dialectRowsIllegal",
  model_route_decision_count: "readings.modelRouteDecisionCount",
  model_proposal_present_count: "readings.modelProposalPresentCount",
  model_proposal_absent_count: "readings.modelProposalAbsentCount",
  model_proposal_illegal_count: "readings.modelProposalIllegalCount",
  model_proposal_recovered_count: "readings.modelProposalRecoveredCount",
  platform_limitation_total: "readings.platformLimitationTotal",
  skill_tool_call_count: "readings.skillToolCallCount",
  skill_loaded_count: "readings.skillLoadedCount",
  skill_contract_turn_count: "readings.skillContractTurnCount",
  knowledge_tool_call_count: "readings.knowledgeToolCallCount",
  knowledge_matched_count: "readings.knowledgeMatchedCount",
  claim_source_entry_count: "readings.claimSourceEntryCount",
  claims_with_source_count: "readings.claimsWithSourceCount",
  claims_without_source_reason: "readings.claimsWithoutSourceReason",
  subagent_spawned_count: "readings.subagentSpawnedCount",
  subagent_executed_count: "readings.subagentExecutedCount",
  subagent_never_executed_count: "readings.subagentNeverExecutedCount",
  report_ledger_consistent: "readings.reportLedgerConsistent",
  report_fields_from_platform_count: "readings.reportFieldsFromPlatformCount",
  export_consistent: "readings.exportConsistent",
  export_all_csv_row_count: "readings.exportAllCsvRowCount",
  export_confirmed_csv_row_count: "readings.exportConfirmedCsvRowCount",
  model_call_count: "readings.modelCallCount",
  total_llm_tokens: "readings.totalLlmTokens",
  uncached_llm_tokens: "readings.uncachedLlmTokens",
  cached_prompt_tokens: "readings.cachedPromptTokens",
};

export const READING_GROUPS: { titleKey: string; keys: string[] }[] = [
  {
    titleKey: "readings.group.judgement",
    keys: [
      "judgement_ledger_claim_count",
      "judgement_ledger_accepted_claim_count",
      "ledger_accepted_finding_claim_count",
      "evidence_judged_count",
      "evidence_accepted_count",
      "confirmed_finding_count",
      "channel_level_candidate_count",
      "candidate_finding_count",
      "unrated_row_count",
      "finding_confirmation_ratio",
      "report_fields_from_platform_count",
    ],
  },
  {
    titleKey: "readings.group.coverage",
    keys: [
      "input_discovered_count",
      "input_tested_count",
      "input_untested_count",
      "input_untested_reason",
      "endpoint_unprobed_count",
      "class_coverage_class_count",
      "class_coverage_unit_count",
      "class_coverage_with_accepted_claim",
    ],
  },
  {
    titleKey: "readings.group.tools",
    keys: [
      "tool_call_count",
      "tool_call_failed_count",
      "tool_failure_count",
      "tool_failure_repaired_count",
      "tool_failure_repeated_count",
      "tool_failure_no_retry_count",
      "tool_failure_class_mismatch_count",
      "capability_gap_without_search_count",
    ],
  },
  {
    titleKey: "readings.group.reads",
    keys: [
      "artifact_read_count",
      "artifact_read_resolved_count",
      "artifact_read_unresolved_count",
      "artifact_read_resolvable_ratio",
    ],
  },
  { titleKey: "readings.group.dialect", keys: ["dialect_rows_seen", "dialect_rows_illegal"] },
  {
    titleKey: "readings.group.participation",
    keys: [
      "model_route_decision_count",
      "model_proposal_present_count",
      "model_proposal_absent_count",
      "model_proposal_illegal_count",
      "model_proposal_recovered_count",
      "platform_limitation_total",
    ],
  },
  {
    titleKey: "readings.group.sources",
    keys: [
      "skill_tool_call_count",
      "skill_loaded_count",
      "skill_contract_turn_count",
      "knowledge_tool_call_count",
      "knowledge_matched_count",
      "claim_source_entry_count",
      "claims_with_source_count",
      "claims_without_source_reason",
    ],
  },
  {
    titleKey: "readings.group.subagents",
    keys: ["subagent_spawned_count", "subagent_executed_count", "subagent_never_executed_count"],
  },
  {
    titleKey: "readings.group.delivery",
    keys: [
      "report_ledger_consistent",
      "export_consistent",
      "export_all_csv_row_count",
      "export_confirmed_csv_row_count",
    ],
  },
  {
    titleKey: "readings.group.cost",
    keys: ["model_call_count", "total_llm_tokens", "uncached_llm_tokens", "cached_prompt_tokens"],
  },
];

/**
 * One curated reading, in the shape the reading is.
 *
 * A count and a rate are both numbers in the payload and neither reads right as a bare
 * number here: measured 2026-09-21, the panel printed "总 token 1563914" (unlike the same
 * fact on the deep-test board, which groups it) and "读取可解析率 1" beside "读取成功 4" --
 * a 100% rate reading as a count of one.  The key says which shape it is, so the rendering
 * follows the key rather than guessing.
 */
function formatMetricValue(key: string, value: MetricValue, L: (key: string) => string): string {
  if (typeof value === "boolean") return value ? L("readings.yes") : L("readings.no");
  if (typeof value === "number") {
    if (key.endsWith("_ratio")) return formatPercent(value);
    // Everything else the panel shows as a number is a count (or a small score); the count
    // formatter groups whole numbers and leaves a fractional one exactly as it is.
    return formatCount(value);
  }
  return formatTokenText(value, L("readings.notRecorded"), L);
}

/**
 * The two counts a curated ratio is made of.
 *
 * A rate without its denominator reads as a count -- "读取可解析率 100%" beside "读取成功 4" was
 * the measured version of that (ledger C.151) -- so the tile carries them.
 */
const RATIO_PARTS: Record<string, [string, string]> = {
  finding_confirmation_ratio: ["confirmed_finding_count", "candidate_finding_count"],
  artifact_read_resolvable_ratio: ["artifact_read_resolved_count", "artifact_read_count"],
};

function ratioParts(key: string, values: Metrics): string {
  const parts = RATIO_PARTS[key];
  if (!parts) return "";
  const [numeratorKey, denominatorKey] = parts;
  if (!(numeratorKey in values) || !(denominatorKey in values)) return "";
  return `${formatCount(Number(values[numeratorKey]))} / ${formatCount(Number(values[denominatorKey]))}`;
}

/**
 * A raw reading, as the platform published it.
 *
 * The raw table exists so a support question ("what is this number, and what is it called?")
 * can be answered from the console: the key is the export's key and the value is the
 * export's value.  So this path deliberately does not re-shape numbers -- the curated tiles
 * above are where a reading is written for a reader.
 */
function formatRawValue(value: MetricValue, L: (key: string) => string): string {
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return String(value);
  return formatTokenText(value, "", L);
}

function formatTokenText(
  value: MetricValue,
  whenEmpty: string,
  L: (key: string) => string,
): string {
  const text = String(value ?? "").trim();
  if (!text) return whenEmpty;
  // Some readings are protocol tokens rather than numbers ("untested reason:
  // not_attempted").  A token under a human label is still a token to the reader, so the
  // ones the platform publishes as values get words too.
  const valueKey = VALUE_LABEL_KEYS[text.toLowerCase()];
  if (valueKey) return L(valueKey);
  if (text.startsWith("{") || text.startsWith("[")) {
    // JSON-shaped metrics stay readable: "k=v, k=v" instead of a wall of braces.
    try {
      const parsed = JSON.parse(text) as Record<string, unknown>;
      const pairs = Object.entries(parsed)
        .slice(0, 6)
        .map(([key, item]) => `${key}=${typeof item === "object" ? JSON.stringify(item) : String(item)}`);
      return pairs.join(" · ") + (Object.keys(parsed).length > 6 ? " …" : "");
    } catch {
      return text.length > 160 ? `${text.slice(0, 160)}…` : text;
    }
  }
  return text.length > 160 ? `${text.slice(0, 160)}…` : text;
}

/** Protocol tokens the platform publishes as *values*, not as metric names. */
const VALUE_LABEL_KEYS: Record<string, string> = {
  accepted: "readings.value.accepted",
  refuted: "readings.value.refuted",
  inconclusive: "readings.value.inconclusive",
  not_attempted: "readings.value.notAttempted",
  pending: "readings.value.pending",
  in_progress: "readings.value.inProgress",
};

export function ReportReadings({
  metrics,
  source = "live",
}: {
  metrics?: Metrics | null;
  /** Where the numbers came from: the live view (same source as self_audit) or a
   *  report snapshot.  F57: the panel must not silently mix the two -- a persisted
   *  snapshot lags the live readings (measured: 226 vs 234 judgement records on
   *  one run), and "not recorded" then reads as "this run had none". */
  source?: "live" | "report";
}) {
  const { L } = useI18n();
  const [rawQuery, setRawQuery] = useState("");
  const rawPaging = usePaging(20, (count) => L("readings.raw.total", { count }));

  /** The source line, in the operator's language, without inventing a timestamp. */
  const sourceLabel = source === "live" ? L("readings.source.live") : L("readings.source.report");
  const values = metrics || {};
  const curated = new Set(Object.values(READING_GROUPS).flatMap((group) => group.keys));
  const rawKeys = Object.keys(values)
    .filter((key) => !curated.has(key))
    .sort();
  const needle = rawQuery.trim().toLowerCase();
  const rawRows = (needle ? rawKeys.filter((key) => key.toLowerCase().includes(needle)) : rawKeys).map(
    (key) => ({ key, value: formatRawValue(values[key], L) }),
  );
  const rawColumns: ColumnsType<{ key: string; value: string }> = [
    {
      title: L("readings.raw.columnMetric"),
      dataIndex: "key",
      key: "key",
      // The key *is* the reading here: this table exists so a support question ("what is
      // this number?") can be answered from the console, and the key is what the export
      // and the API call it.  It used to print a second, un-translated "humanised" copy of
      // the same key above this one -- 169 rows of English pseudo-names in a Chinese
      // console, saying nothing the key does not.
      width: "58%",
      render: (key: string) => <code className="report-readings-raw-key">{key}</code>,
    },
    {
      title: L("readings.raw.columnValue"),
      dataIndex: "value",
      key: "value",
      render: (value: string) => <span className="report-readings-raw-value">{value}</span>,
    },
  ];

  return (
    <section className="report-readings" data-testid="report-readings">
      <div className="report-readings-head">
        <strong>{L("readings.title")}</strong>
        <span className="muted">{L("readings.hint")}</span>
        <span className="muted report-readings-source">{sourceLabel}</span>
      </div>
      <div className="report-readings-summary">
        {READING_SUMMARY(values).map((tile) => (
          <div className={`report-readings-summary-tile tone-${tile.tone}`} key={tile.key}>
            <span className="report-readings-summary-label">{L(tile.labelKey)}</span>
            <span className="report-readings-summary-value">
              {tile.key in values ? (
                <>
                  {formatMetricValue(tile.key, values[tile.key], L)}
                  {tile.ratio ? (
                    <small className="report-readings-summary-of"> / {tile.ratio}</small>
                  ) : null}
                </>
              ) : (
                <span className="is-unrecorded">{L("readings.notRecorded")}</span>
              )}
            </span>
          </div>
        ))}
      </div>
      <div className="report-readings-groups">
        {READING_GROUPS.map((group) => (
          <div className="report-readings-group" key={group.titleKey}>
            <div className="report-readings-group-title">{L(group.titleKey)}</div>
            <div className="report-readings-tiles">
              {group.keys.map((key) => (
                <div
                  className={`report-readings-tile${key in values ? "" : " is-unrecorded"}`}
                  key={key}
                >
                  <span className="report-readings-label">{L(READING_LABEL_KEYS[key])}</span>
                  <span className="report-readings-value">
                    {key in values ? formatMetricValue(key, values[key], L) : L("readings.notRecorded")}
                    {key in values && ratioParts(key, values) ? (
                      <small className="report-readings-of"> · {ratioParts(key, values)}</small>
                    ) : null}
                  </span>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
      {rawKeys.length ? (
        <AdvancedSection title={L("readings.raw", { count: rawKeys.length })} description={L("readings.rawHint")}>
          {/* The tail is ~160 readings.  As one list it was a wall nobody could scan; as a
              searchable table with paging it answers "what is this number" without the
              reader scrolling through every other number first. */}
          <div className="report-readings-raw-toolbar">
            <Input.Search
              allowClear
              value={rawQuery}
              onChange={(event) => setRawQuery(event.target.value)}
              placeholder={L("readings.raw.search")}
            />
          </div>
          <Table
            size="small"
            rowKey="key"
            columns={rawColumns}
            dataSource={rawRows}
            pagination={rawPaging.pagination}
            locale={{ emptyText: L("readings.raw.noMatch") }}
          />
        </AdvancedSection>
      ) : null}
    </section>
  );
}
