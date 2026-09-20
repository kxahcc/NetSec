import ReactMarkdown from "react-markdown";
import { formatTimestamp } from "../product/time-format";
import remarkGfm from "remark-gfm";
import { Alert, Button, Dropdown, Form, Input, Modal, Pagination, Select, Space, Switch, Tag, Typography } from "antd";
import {
  DownloadOutlined,
  FileExcelOutlined,
  FileMarkdownOutlined,
  FilePdfOutlined,
} from "@ant-design/icons";
import { useEffect, useState } from "react";

import { api, downloadFile } from "../api";

import { Badge, Empty, Panel } from "./ui";
import { AdvancedSection } from "./product-workspace";
import { useI18n } from "../i18n";
import { compact } from "../ui-format";
import { settingsActionLabel } from "../features/settings/settings-support";
import {
  evidenceCitationNumber,
  linkEvidenceCitations,
  normalizeReportMarkdown,
} from "./report-display";
import { ReportReadings } from "./report-readings";
import { observedText, replaceNothingObserved } from "../product/observed-value";
import { toolLabel } from "../product/tool-labels";
import { classLabel } from "../product/run-vocabulary";
import type { AgentEvent, EvidenceReference, ReportResponse } from "../types";

type EventFeedTransport = "websocket" | "sse" | "poll";
type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

export function ReportPanel({
  report,
  responseLanguage,
  group = "report",
  exportScope,
  readingsMetrics,
  onOpenEvidence,
}: {
  report: ReportResponse | null;
  responseLanguage: string;
  group?: "report" | "audit";
  // Which document the export endpoints should read.  The panel itself only
  // knows the report payload, and a mission-scope report is served by a
  // different route than an engagement one, so the caller states the scope.
  exportScope?: { kind: "engagement" | "mission"; id: string };
  // F57: the caller may hand over the *live* reading set; without it the panel
  // falls back to the report snapshot and says so.
  readingsMetrics?: Record<string, string | number | boolean> | null;
  // A citation in the document ("Evidence 3") is a reference to an entry the evidence
  // browser can show; the caller decides where that browser lives.
  onOpenEvidence?: (number: number) => void;
}) {
  const { locale, t, L } = useI18n();
  const [exportError, setExportError] = useState("");
  const [exportNotice, setExportNotice] = useState("");
  const [exporting, setExporting] = useState("");
  // A report is readable/exportable as soon as it has content.  The old gate
  // required a persisted `reportdoc_` revision, so the live report the operator
  // was looking at (a perfectly good document) had no export at all.
  const hasContent = Boolean(report && (report.markdown || (report.sections || []).length));
  const finalized = String(report?.lifecycle_status || "") === "final";
  // Row buckets of the report the operator is looking at: used to explain an
  // empty confirmed-findings CSV instead of leaving a bare header file.
  const findingRows = (report?.sections || []).find(
    (section) => section.section_id === "vulnerability_findings",
  )?.items || [];
  const observationRowCount =
    (report?.sections || []).find((section) => section.section_id === "attack_surface_observations")
      ?.items?.length || 0;
  const confirmedRowCount = findingRows.filter(
    (row) => String((row as { status?: unknown }).status || "").toLowerCase() === "confirmed",
  ).length;

  const runExport = async (format: "markdown" | "csv" | "csv-all" | "pdf" | "print") => {
    if (!report || !hasContent) return;
    if (format === "print") {
      window.print();
      return;
    }
    const target =
      exportScope || { kind: "engagement" as const, id: String(report.engagement_id || "") };
    const base =
      target.kind === "mission"
        ? `/missions/${encodeURIComponent(target.id)}`
        : `/engagements/${encodeURIComponent(target.id)}`;
    const params = new URLSearchParams({
      language: responseLanguage,
      kind: group === "audit" ? "audit" : "results",
      view: "latest",
    });
    if (format === "csv") params.set("level", "confirmed");
    if (format === "csv-all") params.set("level", "all");
    const path = `${
      base
    }${
      format === "markdown" ? "/report.md" : format === "pdf" ? "/report.pdf" : "/report.csv"
    }?${params.toString()}`;
    setExporting(format);
    setExportError("");
    setExportNotice("");
    try {
      const fallbackName = `report.${format === "markdown" ? "md" : format === "pdf" ? "pdf" : "csv"}`;
      const result = await downloadFile(path, fallbackName);
      if (format === "csv" && result.rows === 0) {
        // Never let an empty file look like a broken export: say what the scope
        // actually contains and point at the export that does have rows.
        setExportNotice(
          L("generated.exportCsvEmpty", {
            findings: confirmedRowCount,
            observations: observationRowCount,
          }),
        );
      } else if (format === "csv" && result.rows !== null) {
        setExportNotice(L("generated.exportCsvRows", { rows: result.rows }));
      } else if (format === "csv-all" && result.rows !== null) {
        setExportNotice(L("generated.exportCsvRows", { rows: result.rows }));
      }
    } catch (error) {
      setExportError(L("generated.exportFailed", { message: String((error as Error)?.message || error || "unknown error") }));
    } finally {
      setExporting("");
    }
  };

  const exportMenu = {
    items: [
      { key: "markdown", icon: <FileMarkdownOutlined />, label: L("generated.exportMarkdown") },
      { key: "csv", icon: <FileExcelOutlined />, label: L("generated.exportFindingsCsv") },
      { key: "csv-all", icon: <FileExcelOutlined />, label: L("generated.exportFindingsCsvAll") },
      { key: "pdf", icon: <FilePdfOutlined />, label: L("generated.exportPdfServer") },
      { key: "print", icon: <FilePdfOutlined />, label: L("generated.exportPdfPrint") },
    ],
    onClick: ({ key }: { key: string }) => {
      void runExport(key as "markdown" | "csv" | "csv-all" | "pdf" | "print");
    },
  };
  return (
    <Panel title={t("report.title")} eyebrow={t("report.eyebrow")} span="span-8">
      {report ? (
        <>
          <div className="summary-strip report-lifecycle-summary">
            <Badge tone={report.report_level === "project" ? "proj" : report.report_level === "mission_asm" ? "asm" : "host"}>
              {L(`report.level.${report.report_level || "project"}`)}
            </Badge>
            <Badge tone={report.lifecycle_status === "final" ? "ok" : report.lifecycle_status === "in_review" ? "warn" : report.lifecycle_status === "live_summary" ? "neutral" : "ready"}>
              {report.lifecycle_status === "live_summary"
                ? L("report.lifecycle.live")
                : L(`report.lifecycle.status.${report.lifecycle_status}`)}
            </Badge>
            {report.revision > 0 ? <span>{L("report.lifecycle.revision", { revision: report.revision })}</span> : null}
            {!report.is_source_current ? <Badge tone="warn">{L("report.lifecycle.sourceChanged")}</Badge> : null}
            <Dropdown menu={exportMenu} trigger={["click"]} disabled={!hasContent}>
              <Button
                type="primary"
                ghost
                size="small"
                className="report-export-btn"
                icon={<DownloadOutlined />}
                loading={Boolean(exporting)}
                disabled={!hasContent}
              >
                {L("generated.exportMenu")}
              </Button>
            </Dropdown>
          </div>
          {!finalized && hasContent ? (
            <p className="muted report-export-note">{L("generated.reportLiveVersion")}</p>
          ) : null}
          {exportError ? (
            <Alert type="error" showIcon className="report-export-error" message={exportError} />
          ) : null}
          {exportNotice ? (
            <Alert type="info" showIcon className="report-export-notice" message={exportNotice} />
          ) : null}
          {/* F56/F57: the readings the platform publishes live here, not only in the
              API -- and from the live view when the caller has it, so the panel
              never shows a stale snapshot without saying which one it is. */}
          <ReportReadings
            metrics={readingsMetrics ?? report.metrics}
            source={readingsMetrics ? "live" : "report"}
          />
          {hasContent ? (
            report.markdown ? (
              <article id="report-print-area" className="report-markdown">
                <ReactMarkdown
                  remarkPlugins={[remarkGfm]}
                  components={{
                    a: ({ href, children }) => {
                      const number = onOpenEvidence ? evidenceCitationNumber(href) : null;
                      if (number === null || !onOpenEvidence) {
                        return <a href={href}>{children}</a>;
                      }
                      return (
                        <a
                          href={href}
                          className="report-evidence-link"
                          onClick={(event) => {
                            event.preventDefault();
                            onOpenEvidence(number);
                          }}
                        >
                          {children}
                        </a>
                      );
                    },
                  }}
                >
                  {linkEvidenceCitations(normalizeReportMarkdown(report.markdown, L))}
                </ReactMarkdown>
              </article>
            ) : (
              // Sections exist but the narrative has not been written yet: the
              // export route renders the deterministic Markdown, and the panel
              // says so instead of pretending there is nothing to export.
              <Alert
                type="info"
                showIcon
                className="report-maturity-placeholder"
                message={L("generated.reportSectionsOnly")}
                description={L("generated.reportSectionsOnlyHint")}
              />
            )
          ) : (
            <Alert
              type="info"
              showIcon
              className="report-maturity-placeholder"
              message={L("generated.reportNotMature")}
              description={L("generated.reportNotMatureHint")}
            />
          )}
        </>
      ) : (
        <Empty>{t("report.empty")}</Empty>
      )}
    </Panel>
  );
}

function auditReportMarkdown(report: ReportResponse, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const auditSections = (report.sections || []).filter((section) => section.group === "audit");
  if (!auditSections.length) {
    return L("generated.noAuditDetails");
  }
  const lines = [`# ${L("generated.reportAuditDetails")}`, ""];
  for (const section of auditSections) {
    lines.push(`## ${section.title}`, "");
    if (section.summary) lines.push(section.summary, "");
    const items = section.items || [];
    if (!items.length) {
      lines.push(`- ${L("generated.noItems")}`, "");
      continue;
    }
    lines.push(auditSectionMarkdown(section.section_id, items, L), "");
  }
  return lines.join("\n").replace(/\n{3,}/g, "\n\n").trim();
}

function auditSectionMarkdown(
  sectionId: string,
  items: Record<string, unknown>[],
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  if (sectionId === "flow_state" || sectionId === "readiness") {
    return items
      .slice(0, 20)
      .map((item) => auditObjectList(readinessPhrased(item, sectionId, L), L))
      .join("\n");
  }
  const columns = genericColumns(items);
  if (!columns.length) return `- ${L("generated.noItems")}`;
  const header = columns.map((key) => mdCell(auditFieldLabel(key))).join(" | ");
  const sep = columns.map(() => "---").join(" | ");
  const rows = items.slice(0, 40).map((item) =>
    columns.map((key) => mdCell(compact(String(item[key] ?? ""), 180))).join(" | "),
  );
  return [`| ${header} |`, `| ${sep} |`, ...rows.map((row) => `| ${row} |`)].join("\n");
}

function genericColumns(items: Record<string, unknown>[]): string[] {
  const seen: string[] = [];
  for (const item of items) {
    for (const key of Object.keys(item)) {
      if (!seen.includes(key)) seen.push(key);
    }
  }
  return seen.slice(0, 9);
}

function auditObjectList(
  item: Record<string, unknown>,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const entries = Object.entries(item).slice(0, 30);
  if (!entries.length) return `- ${L("generated.noItems")}`;
  return entries
    .map(([key, value]) => `- **${mdCell(auditFieldLabel(key))}**: ${mdCell(compact(String(value ?? ""), 240))}`)
    .join("\n");
}

/**
 * A readiness item's `summary` and `remediation` are codes the console phrases.
 *
 * The deployment checks publish codes (`readiness_install_web_tools`,
 * `readiness_runner_online_counts:2/3`) and the words live in the settings vocabulary; the audit
 * list shows the reader's language instead of the code (ledger C.150, domain D2).
 */
function readinessPhrased(
  item: Record<string, unknown>,
  sectionId: string,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): Record<string, unknown> {
  if (sectionId !== "readiness") return item;
  const phrased: Record<string, unknown> = { ...item };
  for (const field of ["title", "summary", "remediation"] as const) {
    const raw = String(item[field] ?? "").trim();
    if (!raw) continue;
    phrased[field] = settingsActionLabel(raw, L);
  }
  return phrased;
}

function auditFieldLabel(key: string): string {
  return key.replace(/_/g, " ");
}


function readableReportMarkdown(report: ReportResponse, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const sections = new Map((report.sections || []).map((section) => [section.section_id, section]));
  if (!sections.size) {
    return report.markdown;
  }

  const lines = [
    `# ${L("generated.netsecAgentV2EngagementReport")}`,
    "",
    `## ${L("generated.executiveSummary")}`,
    "",
    localizedNarrative(report.executive_summary, L) || L("generated.noEngagementResultIsAvailableYet"),
    "",
  ];

  const summary = sections.get("summary")?.items?.[0] || {};
  if (summary.confirmed_finding_count !== undefined) {
    lines.push(
      `- ${L("generated.confirmedFindings")}: ${summary.confirmed_finding_count}`,
      `- ${L("generated.candidateFindings")}: ${summary.candidate_finding_count}`,
      `- ${L("generated.highestRiskLevel")}: ${localizedValue(summary.highest_risk_level, L)}`,
      "",
    );
  }

  const scope = sections.get("scope")?.items?.[0] || {};
  lines.push(
    `## ${L("generated.authorizedScope")}`,
    "",
    `- ${L("generated.allowedRoots")}: ${listValue(scope.allowed_roots)}`,
    `- ${L("generated.riskMode")}: ${localizedValue(scope.risk_mode, L)}`,
    `- ${L("generated.deniedPatterns")}: ${listValue(scope.denied_patterns)}`,
    "",
  );

  const assets = sections.get("assets")?.items || [];
  lines.push(`## ${L("generated.assetDiscovery.3a9029de")}`, "");
  if (assets.length) {
    lines.push(
      `| ${L("generated.asset")} | ${L("generated.type.169e5ba6")} | ${L("generated.status")} | ${L("generated.ownership.4a6ed0c0")} |`,
      "| --- | --- | --- | --- |",
      ...assets.slice(0, 30).map((item) =>
        `| ${mdCell(item.value)} | ${mdCell(localizedValue(item.type, L))} | ${mdCell(localizedValue(item.status, L))} | ${mdCell(localizedValue(item.ownership_confidence, L))} |`,
      ),
    );
  } else {
    lines.push(L("generated.noAssetHasBeenRecorded"));
  }
  lines.push("");

  const surface = sections.get("web_surface")?.items?.[0] || {};
  lines.push(
    `## ${L("generated.webAttackSurface")}`,
    "",
    `- URL: ${urlListValue(surface.urls)}`,
    `- ${L("generated.technologies")}: ${listValue(surface.technologies)}`,
    `- WAF / CDN: ${localizedListValue([surface.waf, surface.cdn].filter(Boolean), L)}`,
    `- ${L("generated.adminAndLoginEntryPoints")}: ${listValue([...(arrayValue(surface.admin_interfaces)), ...(arrayValue(surface.login_interfaces))])}`,
    `- API: ${listValue(surface.api_endpoints)}`,
    "",
  );

  const findings = sections.get("web_findings")?.items || [];
  lines.push(`## ${L("generated.securityCandidatesAndEvidence")}`, "");
  if (findings.length) {
    findings.slice(0, 30).forEach((item) => {
      lines.push(`### ${mdCell(item.title)}`, "");
      lines.push(`- ${L("generated.riskLevel")}: ${mdCell(localizedValue(item.risk_level || item.severity_signal, L))}`);
      if (item.cwe) lines.push(`- CWE: ${mdCell(item.cwe)}`);
      if (item.category) lines.push(`- ${L("generated.category")}: ${mdCell(localizedValue(item.category, L))}`);
      if (item.target) {
        const suffix = [item.param, item.method].filter(Boolean).join(", ");
        lines.push(`- ${L("generated.target")}: ${mdCell(item.target)}${suffix ? ` (${mdCell(suffix)})` : ""}`);
      }
      if (item.description) {
        lines.push(`- ${L("generated.description")}: ${mdCell(item.description)}`);
      }
      if (item.impact) {
        lines.push(`- ${L("generated.impact")}: ${mdCell(item.impact)}`);
      }
      if (item.poc) {
        lines.push(`- PoC: \`${mdCell(item.poc)}\``);
      }
      if (item.repro) {
        lines.push(`- ${L("generated.reproSteps")}: ${mdCell(item.repro)}`);
      }
      if (item.test_tool) {
        lines.push(`- ${L("generated.testMethod")}: ${mdCell(item.test_tool)}${item.test_command ? ` — \`${mdCell(item.test_command)}\`` : ""}`);
      }
      if (item.remediation) {
        lines.push(`- ${L("generated.remediation")}: ${mdCell(item.remediation)}`);
      }
      if (arrayValue(item.evidence_ids).length) {
        lines.push(`- ${L("generated.evidence.fe46ceba")}: ${arrayValue(item.evidence_ids).join(", ")}`);
      }
      if (arrayValue(item.artifact_uris).length) {
        lines.push(`- ${L("generated.artifacts")}: ${arrayValue(item.artifact_uris).join(", ")}`);
      }
      lines.push("");
    });
  } else {
    lines.push(L("generated.noCandidateFindingIsCurrentlyAvailableThisDoesNotMeanStage1"));
  }
  lines.push("");

  const hostValidation = sections.get("host_validation")?.items || [];
  lines.push(`## ${L("generated.hostValidationFindings")}`, "");
  if (hostValidation.length) {
    hostValidation.slice(0, 20).forEach((item) => {
      lines.push(`### ${mdCell(localizedValue(item.status, L))}`, "");
      if (arrayValue(item.proof_refs).length) {
        lines.push(`- ${L("generated.proofRefs")}: ${arrayValue(item.proof_refs).join(", ")}`);
      }
      if (item.summary) {
        lines.push(`- ${L("generated.summary")}: ${mdCell(String(item.summary).slice(0, 500))}`);
      }
      lines.push("");
    });
  } else {
    lines.push(`- ${L("generated.noHostValidationFindings")}`);
  }
  lines.push("");

  const hostRuns = sections.get("host_runs")?.items || [];
  lines.push(`## ${L("generated.hostAttackChain")}`, "");
  if (hostRuns.length) {
    lines.push(
      `| ${L("generated.target")} | ${L("generated.status")} | ${L("generated.execution")} | ${L("generated.evidencePackages")} |`,
      "| --- | --- | --- | --- |",
      ...hostRuns.slice(0, 20).map((item) =>
        `| ${mdCell(item.target)} | ${mdCell(localizedValue(item.status, L))} | ${mdCell(item.execution_requested ? L("generated.requested") : L("generated.notStarted.0537d507"))} | ${mdCell(item.evidence_sync_count || 0)} |`,
      ),
    );
  } else {
    lines.push(L("generated.noHostRunHasBeenCreated"));
  }
  lines.push("");

  const judgement = sections.get("judgement")?.items || [];
  lines.push(`## ${L("generated.judgementFeedback")}`, "");
  if (judgement.length) {
    const channels = judgement.find((item) => arrayValue(item.proof_channels).length)?.proof_channels || [];
    const submissions = judgement.find((item) => arrayValue(item.submissions).length)?.submissions || [];
    const verdicts = judgement.find((item) => arrayValue(item.judgements).length)?.judgements || [];
    if (arrayValue(channels).length) {
      lines.push(`- ${L("generated.proofChannels")}: ${arrayValue(channels).join(", ")}`);
    }
    if (arrayValue(submissions).length) {
      lines.push(`- ${L("generated.submissions")}:`);
      arrayValue(submissions).slice(0, 10).forEach((sub) => lines.push(`  - ${mdCell(JSON.stringify(sub))}`));
    } else {
      lines.push(`- ${L("generated.noSubmissions")}`);
    }
    arrayValue(verdicts).slice(0, 10).forEach((raw) => {
      const verdict = raw as Record<string, unknown>;
      lines.push(`- ${L("generated.judgement")}: ${mdCell(localizedValue(verdict.status, L))}${verdict.summary ? ` — ${mdCell(String(verdict.summary).slice(0, 300))}` : ""}`);
    });
  } else {
    lines.push(`- ${L("generated.noJudgementFeedback")}`);
  }
  lines.push("");

  const evidence = sections.get("evidence")?.items || [];
  lines.push(
    `## ${L("generated.evidenceConclusion")}`,
    "",
    evidence.length
      ? L("generated.targetBoundEvidenceReferenceSAreRecordedSeeTheEvidenceExplorerBelow", { value1: evidence.length })
      : L("generated.noTargetBoundEvidenceCurrentlySupportsASuccessClaim"),
    "",
  );

  const remediation = sections.get("remediation")?.items || [];
  lines.push(`## ${L("generated.remediationAndNextSteps")}`, "");
  if (remediation.length) {
    remediation.slice(0, 12).forEach((item) => lines.push(`- ${remediationText(item, L)}`));
  } else {
    lines.push(`- ${L("generated.collectAdditionalAssetWebOrHostEvidenceThenRefreshTheReport")}`);
  }
  lines.push("", `> ${L("generated.rawFieldsFingerprintsReadinessConformanceAndAuditTablesAreAvailableInReport")}`);
  return lines.join("\n").replace(/\n{3,}/g, "\n\n").trim();
}

function urlListValue(value: unknown): string {
  const values = arrayValue(value).map((item) => String(item).trim()).filter(Boolean);
  if (!values.length) return "—";
  return values
    .map((item) => (/^https?:\/\//i.test(item) ? `<${item.replace(/[<>]/g, "")}>` : mdCell(item)))
    .join(" / ");
}

function arrayValue(value: unknown): unknown[] {
  return Array.isArray(value) ? value : value === null || value === undefined || value === "" ? [] : [value];
}

function listValue(value: unknown): string {
  const items = arrayValue(value).map((item) => String(item)).filter(Boolean);
  return items.length ? items.join("、") : "—";
}

function localizedListValue(
  value: unknown,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  const items = [...new Set(arrayValue(value).map((item) => localizedValue(item, L)).filter(Boolean))];
  return items.length ? items.join("、") : "—";
}

function mdCell(value: unknown): string {
  return String(value ?? "—").replace(/\|/g, "\\|").replace(/\r?\n/g, " ").slice(0, 180);
}

function localizedValue(value: unknown, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value ?? "").toLowerCase();
  const labels: Record<string, string> = {
    candidate: "generated.candidate.6d684bce", approved: "generated.approved.21391060", rejected: "generated.rejected.0065a32a",
    prepared: "generated.prepared.a07fc1e8", running: "generated.running", succeeded: "generated.succeeded.fa355ea2", failed: "generated.failed", cancelled: "generated.cancelled",
    safe_mode: "generated.safeMode", manual_review: "generated.manualReview", open_mode: "generated.openMode",
    likely_owned: "generated.likelyOwned", confirmed: "generated.confirmed", shared: "generated.shared", third_party: "generated.thirdParty", unknown: "generated.unknown.6c20186d",
    root_domain: "generated.rootDomain", subdomain: "generated.subdomain", service: "generated.service.fe2e55f3", url: "generated.url", ip: "generated.ip", cidr: "generated.cidr", asn: "generated.asn",
    high: "generated.high.757273e6", medium: "generated.medium.7bdc925e", low: "generated.low.4690849d", critical: "generated.critical", info: "report.value.info",
    "service validation": "report.value.serviceValidation", service_validation: "report.value.serviceValidation",
    "stage2 handoff": "report.value.stage2Handoff", stage2_handoff: "report.value.stage2Handoff",
  };
  if (labels[normalized]) return L(labels[normalized]);
  const raw = String(value ?? "").trim();
  if (!raw) return "—";
  // The spellings a writer uses for "nothing here" used to be printed as-is next to translated
  // copy; the shared list decides what counts as "nothing was observed".
  const observed = observedText(raw);
  if (!observed) return L("report.value.noneObserved");
  return observed.replace(/_/g, " ");
}

function localizedNarrative(
  value: unknown,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  return replaceNothingObserved(String(value ?? ""), L, "report.value.noneObserved")
    .replace(/stage2 handoff/gi, L("report.value.stage2Handoff"))
    .replace(/service validation/gi, L("report.value.serviceValidation"));
}

function remediationText(item: Record<string, unknown>, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const driver = String(item.driver || "").toLowerCase();
  const recommendation = String(item.recommendation || "").trim();
  /**
   * The platform names the open item; the model writes the advice.
   *
   * This table used to hold a remediation *paragraph* per driver -- the console's half of a rule
   * table in `reporting.py` that matched words in a finding's title to pick an English sentence
   * (and the console then translated it back).  Two implementations of one deliverable, decided
   * by keywords.  What the platform knows is *which* item is open, so that is all this table
   * says now; the report body's remediation chapter is the model's, and an item whose model
   * advice exists carries it as `recommendation`.
   */
  const labels: Record<string, string> = {
    stage1_missing: "generated.remediationItem.webSurfaceAssessment",
    exposure_signals: "generated.remediationItem.exposureSignals",
    admin_interfaces: "generated.remediationItem.adminInterfaces",
    login_interfaces: "generated.remediationItem.loginInterfaces",
    api_endpoints: "generated.remediationItem.apiEndpoints",
    cdn_waf_origin: "generated.remediationItem.cdnWafOrigin",
  };
  const label = labels[driver];
  if (recommendation) return `${label ? `${L(label)}：` : ""}${recommendation}`;
  if (label) return L(label);
  // A finding's driver is its class, not a platform code: name the class and how much evidence
  // stands behind it, and leave the advice to the report the model wrote.
  return L("generated.remediationItem.openFinding", {
    value1: classLabel(L, driver),
    value2: Array.isArray(item.evidence_ids) ? item.evidence_ids.length : 0,
  });
}

export function AuditEventsPanel({
  events,
  eventFeedStatus,
  liveEventsEnabled,
  setLiveEventsEnabled,
  eventFeedTransport,
  setEventFeedTransport,
  eventStreamConnected,
  eventCursor,
  currentEngagementId,
  runAction,
  pollEngagementEvents,
}: {
  events: AgentEvent[];
  eventFeedStatus: {
    totalEventCount: number;
    lastNewEventCount: number;
    hasMore: boolean;
    cursorFound: boolean;
    lastPollAt: string | number | null;
    error: string;
  };
  liveEventsEnabled: boolean;
  setLiveEventsEnabled: (value: boolean) => void;
  eventFeedTransport: EventFeedTransport;
  setEventFeedTransport: (value: EventFeedTransport) => void;
  eventStreamConnected: boolean;
  eventCursor: string;
  currentEngagementId: string;
  runAction: RunAction;
  pollEngagementEvents: () => Promise<unknown> | unknown;
}) {
  const { locale, t, L } = useI18n();
  const [typeFilter, setTypeFilter] = useState("all");
  const [page, setPage] = useState(1);
  const [selectedEvent, setSelectedEvent] = useState<AgentEvent | null>(null);
  const pageSize = 12;
  const eventTypes = Array.from(new Set(events.map((event) => event.event_type))).sort();
  const filtered = typeFilter === "all" ? events : events.filter((event) => event.event_type === typeFilter);
  const sorted = [...filtered].sort((left, right) => String(right.created_at || "").localeCompare(String(left.created_at || "")));
  const paged = sorted.slice((page - 1) * pageSize, page * pageSize);
  const transportLabel =
    eventFeedTransport === "websocket"
      ? eventStreamConnected
        ? L("generated.websocketConnected")
        : "WebSocket"
      : eventFeedTransport === "sse"
        ? eventStreamConnected
          ? L("generated.sseConnected")
          : "SSE"
        : L("generated.poll");
  const transportTone =
    eventFeedTransport !== "poll" && eventStreamConnected
      ? "ok"
      : eventFeedTransport !== "poll"
        ? "warn"
        : "neutral";

  return (
    <Panel title={t("audit.title")} eyebrow={t("audit.eyebrow")} span="span-4">
      <div className="summary-strip">
        <span>{t("audit.shown", { shown: sorted.length, total: eventFeedStatus.totalEventCount || events.length })}</span>
        <span>{t("audit.new", { count: eventFeedStatus.lastNewEventCount })}</span>
        <Badge tone={liveEventsEnabled && !eventFeedStatus.error ? "ok" : eventFeedStatus.error ? "danger" : "neutral"}>
          {liveEventsEnabled ? t("audit.live") : t("audit.paused")}
        </Badge>
        {eventFeedStatus.hasMore ? <Badge tone="warn">{t("audit.more")}</Badge> : null}
        {!eventFeedStatus.cursorFound ? <Badge tone="warn">{t("audit.cursorReset")}</Badge> : null}
      </div>
      <Space className="audit-event-controls" wrap>
        <Switch checked={liveEventsEnabled} onChange={setLiveEventsEnabled} />
        <span>{t("audit.liveEvents")}</span>
        <Button onClick={() => runAction(() => pollEngagementEvents(), t("error.eventPoll"))} disabled={!currentEngagementId}>
          {t("audit.pollNow")}
        </Button>
      </Space>
      <AdvancedSection title={L("generated.eventStreamDetails")} className="report-meta-details compact compact-advanced">
        <div className="summary-strip">
          <Badge tone={transportTone}>{transportLabel}</Badge>
          <span>{eventFeedTransport.toUpperCase()}</span>
          {eventFeedStatus.lastPollAt ? <span>{t("audit.lastUpdate")} {formatTimestamp(eventFeedStatus.lastPollAt)}</span> : null}
        </div>
        <Form layout="vertical" className="compact-antd-form">
          <Form.Item label={L("generated.eventFeedTransport")}>
            <Select
              value={eventFeedTransport}
              onChange={(value) => setEventFeedTransport(value as EventFeedTransport)}
              aria-label={L("generated.eventFeedTransport")}
              options={[
                { value: "websocket", label: "WebSocket" },
                { value: "sse", label: "SSE" },
                { value: "poll", label: L("generated.poll") },
              ]}
            />
          </Form.Item>
        </Form>
        <p className="muted">
          {L("generated.cursor")} {compact(eventCursor, 24) || "-"}
          {eventFeedStatus.error ? ` · ${eventFeedStatus.error}` : ""}
        </p>
      </AdvancedSection>
      <Space className="audit-event-filters" wrap>
        <Select
          style={{ minWidth: 220 }}
          value={typeFilter}
          onChange={(value) => {
            setTypeFilter(String(value));
            setPage(1);
          }}
          options={[
            { value: "all", label: L("generated.allEventTypes") },
            ...eventTypes.map((eventType) => ({ value: eventType, label: eventLabel(eventType, L) })),
          ]}
        />
      </Space>
      <ol className="event-list event-list-paged">
        {paged.map((event) => (
          <li key={event.event_id}>
            <div className="event-row-main">
              <Tag color={eventTone(event.event_type)}>{eventLabel(event.event_type, L)}</Tag>
              <span>{actorLabel(event.actor, L)}</span>
              <small>{formatTimestamp(event.created_at)}</small>
              <Button type="link" size="small" onClick={() => setSelectedEvent(event)}>
                {L("generated.viewDetails")}
              </Button>
            </div>
            <div className="event-row-summary muted">{eventPayloadSummary(event, L)}</div>
          </li>
        ))}
      </ol>
      {!paged.length && <Empty>{t("audit.noEvents")}</Empty>}
      {filtered.length > pageSize && (
        <Pagination
          className="audit-pagination"
          current={page}
          pageSize={pageSize}
          total={filtered.length}
          showSizeChanger={false}
          onChange={setPage}
        />
      )}
      <Modal
        open={Boolean(selectedEvent)}
        onCancel={() => setSelectedEvent(null)}
        footer={null}
        title={selectedEvent ? eventLabel(selectedEvent.event_type, L) : ""}
        width={720}
      >
        <div className="summary-strip">
          <span>{selectedEvent ? actorLabel(selectedEvent.actor, L) : ""}</span>
          <span>{selectedEvent ? formatTimestamp(selectedEvent.created_at) : ""}</span>
          <span>{selectedEvent ? compact(selectedEvent.event_id, 40) : ""}</span>
        </div>
        <pre className="event-detail-json">{selectedEvent ? JSON.stringify(selectedEvent.payload ?? {}, null, 2) : ""}</pre>
      </Modal>
    </Panel>
  );
}

/** One order for the explorer list, shared by the list and by "jump to this citation". */
function compareEvidenceRefs(left: EvidenceReference, right: EvidenceReference): number {
  return (
    Number(right.confidence || 0) - Number(left.confidence || 0) ||
    String(right.observed_at || "").localeCompare(String(left.observed_at || ""))
  );
}

export function EvidenceExplorerPanel({
  evidenceRefs,
  allEvidenceRefs,
  engagementId,
  events = [],
  evidenceIndex = {},
  focusNumber = null,
}: {
  evidenceRefs: EvidenceReference[];
  allEvidenceRefs?: EvidenceReference[];
  engagementId: string;
  events?: AgentEvent[];
  // A citation the operator just clicked in the report ("Evidence 3"): show that entry.
  focusNumber?: number | null;
  evidenceIndex?: Record<
    string,
    {
      tool_id?: string;
      method?: string;
      url?: string;
      command?: string;
      summary?: string;
      facts?: string;
    }
  >;
}) {
  const { locale, L } = useI18n();
  const [stageFilter, setStageFilter] = useState("all");
  const [typeFilter, setTypeFilter] = useState("all");
  const [toolFilter, setToolFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const [detail, setDetail] = useState<EvidenceReference | null>(null);
  const [focusedId, setFocusedId] = useState("");
  const [content, setContent] = useState<{ busy: boolean; text: string; error: string }>({ busy: false, text: "", error: "" });
  const pageSize = 8;
  const stages = Array.from(new Set(evidenceRefs.map((ref) => String(ref.stage || "unknown")))).sort();
  const types = Array.from(new Set(evidenceRefs.map((ref) => String(ref.evidence_type || "unknown")))).sort();
  // Enrich evidence ids with tool/method/url/summary from tool envelopes so the
  // explorer is indexable (tool filter + readable snippet) instead of a wall of
  // raw_output entries.
  // Global evidence number shared with the report ("Evidence 1..N"): the
  // report cites these numbers, so the explorer shows the same index. Always
  // number from the full engagement list even when a mission scope filters
  // the displayed subset.
  const numberSource = allEvidenceRefs && allEvidenceRefs.length > 0 ? allEvidenceRefs : evidenceRefs;
  const evidenceNumber = new Map(numberSource.map((ref, index) => [ref.evidence_id, index + 1]));
  const evidenceMeta = new Map<string, { tool_id: string; method: string; url: string; summary: string }>();
  // Prefer the backend material index (same source as the Report Writer):
  // it covers every evidence id across all tool envelopes, not only the
  // recent events window. Event parsing below remains as a fallback.
  for (const [eid, meta] of Object.entries(evidenceIndex || {})) {
    if (eid && !evidenceMeta.has(eid)) {
      evidenceMeta.set(eid, {
        tool_id: String(meta.tool_id || ""),
        method: String(meta.method || "").toUpperCase(),
        url: String(meta.url || ""),
        summary: String(meta.summary || "").replace(/\s+/g, " ").slice(0, 220),
      });
    }
  }
  for (const event of events || []) {
    const payload = (event.payload && typeof event.payload === "object" ? event.payload : {}) as Record<string, unknown>;
    const envelopes = Array.isArray(payload.tool_result_envelopes) ? (payload.tool_result_envelopes as Record<string, unknown>[]) : [];
    for (const env of envelopes) {
      const refs = Array.isArray(env.evidence_refs) ? (env.evidence_refs as Record<string, unknown>[]) : [];
      if (!refs.length) continue;
      const args = (env.request_arguments && typeof env.request_arguments === "object" ? env.request_arguments : {}) as Record<string, unknown>;
      const method = String(args.method || "").toUpperCase();
      const url = String(args.url || "");
      const summary = String(env.summary || "").replace(/\s+/g, " ").slice(0, 220);
      for (const ref of refs) {
        const eid = String(ref.evidence_id || "");
        if (eid && !evidenceMeta.has(eid)) {
          evidenceMeta.set(eid, { tool_id: String(env.tool_id || ""), method, url, summary });
        }
      }
    }
  }
  const tools = Array.from(new Set(Array.from(evidenceMeta.values()).map((m) => m.tool_id).filter(Boolean))).sort();
  const needle = query.trim().toLowerCase();
  const filtered = evidenceRefs.filter((ref) => {
    if (stageFilter !== "all" && String(ref.stage || "") !== stageFilter) return false;
    if (typeFilter !== "all" && String(ref.evidence_type || "") !== typeFilter) return false;
    const meta = evidenceMeta.get(ref.evidence_id);
    if (toolFilter !== "all" && String(meta?.tool_id || "") !== toolFilter) return false;
    if (needle) {
      const number = evidenceNumber.get(ref.evidence_id);
      const haystack = [
        ref.evidence_id,
        ref.artifact_uri,
        ref.artifact_hash,
        JSON.stringify(ref.target_binding || {}),
        meta?.tool_id || "",
        meta?.url || "",
        meta?.summary || "",
        number ? `证据 ${number}` : "",
        number ? String(number) : "",
      ]
        .join(" ")
        .toLowerCase();
      if (!haystack.includes(needle)) return false;
    }
    return true;
  });
  const sorted = [...filtered].sort(
    (left, right) => compareEvidenceRefs(left, right),
  );
  const paged = sorted.slice((page - 1) * pageSize, page * pageSize);
  // Following a citation means showing the entry it names: clear whatever filter would hide
  // it, land on its page, and mark it so the reader can see which one the report meant.
  useEffect(() => {
    if (!focusNumber) return;
    const targetId = Array.from(evidenceNumber.entries())
      .find(([, number]) => number === focusNumber)?.[0];
    if (!targetId) return;
    setStageFilter("all");
    setTypeFilter("all");
    setToolFilter("all");
    setQuery("");
    setFocusedId(targetId);
    const ordered = [...evidenceRefs].sort((left, right) => compareEvidenceRefs(left, right));
    const position = ordered.findIndex((ref) => ref.evidence_id === targetId);
    setPage(position >= 0 ? Math.floor(position / pageSize) + 1 : 1);
  }, [focusNumber, evidenceRefs, evidenceNumber]);
  useEffect(() => {
    if (!focusedId) return;
    const node = Array.from(document.querySelectorAll<HTMLElement>(".evidence-ref-card")).find(
      (element) => element.dataset.evidenceId === focusedId,
    );
    node?.scrollIntoView({ block: "center", behavior: "smooth" });
  }, [focusedId, page]);
  const openDetail = (ref: EvidenceReference) => {
    setDetail(ref);
    setContent({ busy: true, text: "", error: "" });
    (api.readEngagementResource(engagementId, {
      uri: ref.artifact_uri,
      mode: "head",
      max_chars: 5000,
      reason: "evidence review",
    }) as Promise<{ status?: string; text?: string; error?: string }>)
      .then((result) => {
        setContent({
          busy: false,
          text: String(result?.text || ""),
          error: result?.status && result.status !== "ok" ? String(result.status) : result?.error || "",
        });
      })
      .catch((reason: unknown) => {
        setContent({ busy: false, text: "", error: reason instanceof Error ? reason.message : String(reason) });
      });
  };

  return (
    <Panel title={L("generated.evidenceExplorer")} eyebrow={L("generated.evidenceSummary")} span="span-4">
      <div className="summary-strip">
        <span>
          {filtered.length} / {evidenceRefs.length} {L("generated.refs.1fdab213")}
        </span>
        {Object.entries(
          evidenceRefs.reduce<Record<string, number>>((counts, ref) => {
            const stage = String(ref.stage || "unknown");
            counts[stage] = (counts[stage] || 0) + 1;
            return counts;
          }, {}),
        )
          .slice(0, 4)
          .map(([stage, count]) => (
            <span key={stage}>
              {stageLabel(stage, L)} {count}
            </span>
          ))}
      </div>
      <Space className="evidence-explorer-filters" wrap>
        <Select
          style={{ minWidth: 150 }}
          value={stageFilter}
          onChange={(value) => {
            setStageFilter(String(value));
            setPage(1);
          }}
          options={[
            { value: "all", label: L("generated.allStages") },
            ...stages.map((stage) => ({ value: stage, label: stageLabel(stage, L) })),
          ]}
        />
        <Select
          style={{ minWidth: 170 }}
          value={typeFilter}
          onChange={(value) => {
            setTypeFilter(String(value));
            setPage(1);
          }}
          options={[
            { value: "all", label: L("generated.allTypes") },
            ...types.map((type) => ({ value: type, label: evidenceTypeLabel(type, L) })),
          ]}
        />
        {tools.length ? (
          <Select
            style={{ minWidth: 160 }}
            value={toolFilter}
            onChange={(value) => {
              setToolFilter(String(value));
              setPage(1);
            }}
            options={[
              { value: "all", label: L("generated.allTools") },
              ...tools.map((tool) => ({ value: tool, label: tool })),
            ]}
          />
        ) : null}
        <Input
          allowClear
          style={{ width: 190 }}
          placeholder={L("generated.searchEvidence")}
          onChange={(event) => {
            setQuery(event.target.value);
            setPage(1);
          }}
        />
      </Space>
      <div className="evidence-explorer-list">
        {paged.map((ref) => (
          <article
            className={`evidence-ref-card${focusedId === ref.evidence_id ? " evidence-ref-card-focused" : ""}`}
            data-evidence-id={ref.evidence_id}
            key={ref.evidence_id}
          >
            <div className="evidence-ref-header">
              <div>
                <strong>
                  {(() => {
                    const meta = evidenceMeta.get(ref.evidence_id);
                    // The tool's name, not its id: this is the card's title, and the console
                    // names tools in one place (measured: rows headed "kali_bash_exec" and
                    // "resource_read" beside Chinese copy).
                    return meta?.tool_id
                      ? toolLabel(meta.tool_id, L) || evidenceTypeLabel(ref.evidence_type, L)
                      : evidenceTypeLabel(ref.evidence_type, L);
                  })()}
                </strong>
                <small>
                  {stageLabel(ref.stage, L)} · {targetBindingLabel(ref.target_binding, L)}
                </small>
              </div>
              <Badge tone="info">
                {(() => {
                  const number = evidenceNumber.get(ref.evidence_id);
                  return number
                    ? L("generated.evidenceNumber", { value1: number })
                    : L("generated.evidenceUnnumbered");
                })()}
              </Badge>
              <Badge tone={confidenceTone(ref.confidence)}>{Math.round(Number(ref.confidence || 0) * 100)}%</Badge>
            </div>
            {(() => {
              const meta = evidenceMeta.get(ref.evidence_id);
              if (!meta) return null;
              const bits: string[] = [];
              if (meta.method) bits.push(meta.method);
              if (meta.url) bits.push(compact(meta.url, 64));
              if (meta.summary) bits.push(meta.summary);
              if (!bits.length) return null;
              return <p className="evidence-ref-tool muted">{bits.join(" · ")}</p>;
            })()}
            <div className="evidence-ref-type muted">
              <Badge tone="neutral">{evidenceTypeLabel(ref.evidence_type, L)}</Badge>
            </div>
            <div className="evidence-ref-meta muted">
              <span>{ref.observed_at ? formatTimestamp(ref.observed_at) : "-"}</span>
              <span title={ref.evidence_id}>
                {L("generated.evidenceReference")}: {compact(ref.evidence_id, 22)}
              </span>
              <span title={ref.artifact_uri}>
                {L("generated.evidenceArtifact")}: {compact(ref.artifact_uri, 48)}
              </span>
            </div>
            <Space wrap>
              <Button size="small" onClick={() => openDetail(ref)}>
                {L("generated.viewContent")}
              </Button>
              <Button
                size="small"
                onClick={() => {
                  void navigator.clipboard?.writeText(ref.evidence_id);
                }}
              >
                {L("generated.copyRef")}
              </Button>
            </Space>
          </article>
        ))}
      </div>
      {!paged.length && <Empty>{L("generated.noEvidenceYetAgentExecutionWillSummarizeEvidenceByStageTargetAnd")}</Empty>}
      {filtered.length > pageSize && (
        <Pagination
          className="evidence-pagination"
          current={page}
          pageSize={pageSize}
          total={filtered.length}
          showSizeChanger={false}
          onChange={setPage}
        />
      )}
      <Modal
        open={Boolean(detail)}
        onCancel={() => setDetail(null)}
        footer={null}
        title={detail ? evidenceTypeLabel(detail.evidence_type, L) : ""}
        width={760}
      >
        {detail ? (
          <div className="evidence-detail">
            <div className="summary-strip">
              <span>{stageLabel(detail.stage, L)}</span>
              <span>{targetBindingLabel(detail.target_binding, L)}</span>
              <span>{detail.observed_at ? formatTimestamp(detail.observed_at) : "-"}</span>
            </div>
            <p className="muted">
              {L("generated.evidenceReference")}: {detail.evidence_id}
              <br />
              {L("generated.evidenceArtifact")}: {detail.artifact_uri}
              <br />
              {L("generated.evidenceHash")}: {detail.artifact_hash || "-"}
            </p>
            {content.busy ? <Alert type="info" showIcon message={L("generated.loadingEvidence")} /> : null}
            {content.error ? <Alert type="error" showIcon message={content.error} /> : null}
            {content.text ? <pre className="evidence-detail-text">{content.text}</pre> : null}
          </div>
        ) : null}
      </Modal>
    </Panel>
  );
}

function eventTone(value: string): string {
  const normalized = String(value || "").toLowerCase();
  if (normalized.includes("error") || normalized.includes("failed") || normalized.includes("blocked") || normalized.includes("rejected")) return "danger";
  if (normalized.includes("completed") || normalized.includes("approved") || normalized.includes("accepted") || normalized.includes("confirmed")) return "ok";
  if (normalized.includes("wait") || normalized.includes("pending") || normalized.includes("paused")) return "warn";
  return "neutral";
}

function eventPayloadSummary(event: AgentEvent, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const payload = event.payload && typeof event.payload === "object" ? event.payload : {};
  const bits: string[] = [];
  // Field labels must be localised names, not the raw payload key: rendering
  // `worker_kind` as "worker kind:" showed users internal identifiers.
  const fieldLabels: Record<string, string> = {
    summary: "generated.summary",
    message: "generated.message",
    status: "generated.status",
    tool_id: "generated.fieldTool",
    command: "generated.fieldCommand",
    worker_kind: "generated.fieldWorker",
    task_id: "generated.fieldTask",
    host_stage_node: "generated.fieldStageNode",
  };
  for (const key of ["summary", "message", "status", "tool_id", "command", "worker_kind", "task_id", "host_stage_node"]) {
    const value = payload[key];
    if (value !== undefined && value !== null && String(value).trim()) {
      bits.push(`${L(fieldLabels[key])}: ${compact(String(value), 170)}`);
    }
  }
  const metadata = payload.metadata && typeof payload.metadata === "object" ? (payload.metadata as Record<string, unknown>) : {};
  const entrypoint = metadata.entrypoint;
  if (entrypoint && String(entrypoint).trim()) {
    bits.push(`${L("generated.fieldNode")}: ${compact(String(entrypoint), 90)}`);
  }
  const lifecycle = payload.lifecycle && typeof payload.lifecycle === "object" ? (payload.lifecycle as Record<string, unknown>) : {};
  const reportMeta = payload.report && typeof payload.report === "object" ? (payload.report as Record<string, unknown>) : {};
  if (lifecycle.report_id && String(lifecycle.report_id)) bits.push(`${L("generated.fieldReport")}: ${compact(String(lifecycle.report_id), 34)}`);
  if (lifecycle.revision !== undefined && lifecycle.revision !== null) bits.push(`${L("generated.fieldRevision")}: ${lifecycle.revision}`);
  if (reportMeta.report_kind && String(reportMeta.report_kind)) bits.push(`${L("generated.kind")}: ${String(reportMeta.report_kind)}`);
  if (payload.note && String(payload.note).trim()) bits.push(`${L("generated.fieldNote")}: ${compact(String(payload.note), 130)}`);
  if (!bits.length) return L("generated.noAdditionalDetails");
  return bits.join(" · ");
}

function eventLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = value.toLowerCase();
  const labels: Record<string, string> = {
    engagement_created: "generated.engagementCreated",
    operator_intake_planned: "generated.agentPlannedTheTask",
    operator_intake_committed: "generated.taskConfirmed",
    asset_candidate_ingested: "generated.candidateAssetDiscovered",
    asset_approved: "generated.assetApproved",
    asset_rejected: "generated.assetRejected",
    web_surface_probe_completed: "generated.webProbeCompleted",
    handoff_preview_created: "generated.hostHandoffPreviewCreated",
    host_run_created: "generated.hostRunCreated",
    host_stage_materialized: "generated.hostStageMaterialized",
    host_stage_run_completed: "generated.hostStageRunCompleted",
    evidence_recorded: "generated.evidenceRecorded",
    report_generated: "generated.reportGenerated",
    skill_draft_created: "generated.skillDraftCreated",
    knowledge_source_imported: "generated.knowledgeSourceImported",
    "agent.runtime.task.created": "generated.taskCreated",
    "agent.runtime.task.updated": "generated.taskUpdated.a3fa58b1",
    "agent.runtime.session.paused": "generated.sessionInterrupted",
    "agent.runtime.session.continued": "generated.sessionContinued",
    "agent.runtime.session.forked": "generated.sessionForked",
    "agent_runtime.task_created": "generated.agentTaskCreated.0f745835",
    "agent_runtime.host_stage_materialized": "generated.hostProofLoopMaterialized",
    "web_surface.assessed": "generated.webSurfaceAssessed",
    "targets.selected": "generated.targetsSelected",
    "handoffs.previewed": "generated.hostHandoffPreviewed",
    "host_run.prepared": "generated.hostRunPrepared",
    "host_runs.prepared": "generated.hostRunsPrepared",
    "agent.action.approved": "generated.operatorActionApproved",
    "agent.action.rejected": "generated.operatorActionRejected",
    "agent.action.completed": "generated.operatorActionCompleted",
    "report.draft_created": "generated.reportDraftCreated",
    "report.review_submitted": "generated.reportReviewSubmitted",
    "report.finalized": "generated.reportFinalized",
    "report.superseded": "generated.reportSuperseded",
    "report.deleted": "generated.reportDeleted",
    "report.live_summary": "generated.reportLiveSummary",
    "agent_runtime.report_writer_completed": "generated.reportWriterCompleted",
    "agent_runtime.benchmark_verdict": "generated.benchmarkVerdict",
    "agent_runtime.host_stage_tool_loop_progress": "generated.toolLoopProgress",
    "agent_runtime.host_stage_run_completed": "generated.hostStageRunCompleted",
    "agent_runtime.evidence_recorded": "generated.evidenceRecorded",
    "agent_runtime.memory_snapshot_recorded": "generated.memorySnapshotRecorded",
  };
  if (labels[normalized]) return L(labels[normalized]);
  return normalized.replace(/_/g, " ");
}

function stageLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, string> = {
    web_asset: "generated.stage1WebAsset",
    web_asset_intelligence: "generated.stage1WebAsset",
    host_pentest: "generated.stage2HostPentest",
    command_primitive: "generated.commandPrimitive",
    l4: "generated.l4ControlProof",
    l5: "generated.l5ImpactProof",
  };
  const label = labels[normalized];
  return label ? L(label) : String(value || "-").replace(/_/g, " ");
}

function evidenceTypeLabel(value: string | null | undefined, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = String(value || "").toLowerCase();
  // The contract's EvidenceType, one label each.  The table used to name two keys the
  // contract does not have (tool_output, http_response) and miss three it does, so an
  // evidence row of the most common type was titled with its own token: measured on r25
  // (2026-09-21), every card read "raw output" in a Chinese console.  A guard compares this
  // table against the enum, so a type cannot reach the operator unnamed.
  const labels: Record<string, string> = {
    raw_output: "generated.evidenceTypeRawOutput",
    callback: "generated.callback",
    readback: "generated.targetReadback",
    session: "generated.session.6aaea388",
    screenshot: "generated.screenshot",
    before_after: "generated.beforeAfter",
    operator_decision: "generated.evidenceTypeOperatorDecision",
    report_fragment: "generated.evidenceTypeReportFragment",
  };
  const label = labels[normalized];
  return label ? L(label) : String(value || L("generated.evidence.fe46ceba")).replace(/_/g, " ");
}

function targetBindingLabel(binding: Record<string, string | number | null>, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const target = binding.url || binding.domain || binding.host || binding.ip || binding.service || binding.run_id || binding.asset_id;
  return target ? compact(String(target), 58) : L("generated.unboundTarget");
}

function confidenceTone(confidence: number): string {
  if (confidence >= 0.8) return "ok";
  if (confidence >= 0.45) return "warn";
  return "neutral";
}

function actorLabel(value: string, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const normalized = value.toLowerCase();
  const labels: Record<string, string> = {
    operator: "generated.operator",
    user: "generated.user",
    agent: "generated.agent.c84b5b39",
    supervisor: "generated.supervisor",
    system: "generated.system",
    web_asset_agent: "generated.webAssetAgent",
    host_agent: "generated.hostAgent",
    evidence_judge: "generated.evidenceJudge.0c120744",
    worker_pool: "generated.maintenanceExecution",
    control_plane: "generated.controlPlane",
    tool_runtime: "generated.toolRuntime",
    "embedded agent worker": "generated.embeddedAgentWorker",
    embedded_agent_worker: "generated.embeddedAgentWorker",
    report_writer: "generated.reportWriter",
  };
  if (labels[normalized]) return L(labels[normalized]);
  return value.replace(/_/g, " ");
}
