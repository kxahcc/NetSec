import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { Button, Form, Select, Space, Switch } from "antd";

import { Badge, Empty, Panel } from "./ui";
import { AdvancedSection } from "./product-workspace";
import { useI18n } from "../i18n";
import { compact } from "../ui-format";
import type { AgentEvent, EvidenceReference, ReportResponse } from "../types";

type EventFeedTransport = "websocket" | "sse" | "poll";
type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

export function ReportPanel({
  report,
  responseLanguage,
  group = "report",
}: {
  report: ReportResponse | null;
  responseLanguage: string;
  group?: "report" | "audit";
}) {
  const { locale, t, L } = useI18n();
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
          </div>
          <article className="report-markdown">
            <ReactMarkdown remarkPlugins={[remarkGfm]}>
              {group === "audit" ? auditReportMarkdown(report, L) : readableReportMarkdown(report, L)}
            </ReactMarkdown>
          </article>
          {group === "audit" ? (
            <AdvancedSection
              title={L("generated.rawReportMarkdown")}
              description={L("generated.openWhenYouNeedRawFieldsFingerprintsOrCompleteAuditTables")}
              className=""
            >
              <div className="summary-strip">
                <span>{L("generated.report")} {compact(report.report_id, 24)}</span>
                <span>{L("generated.sourceFingerprint")} {compact(report.source_sha256, 16)}</span>
                <span>{L("generated.markdownFingerprint")} {compact(report.markdown_sha256, 16)}</span>
                <span>{t("agent.responseLanguage")}: {report.response_language || responseLanguage}</span>
              </div>
              <article className="report-markdown">
                <ReactMarkdown remarkPlugins={[remarkGfm]}>{report.markdown}</ReactMarkdown>
              </article>
            </AdvancedSection>
          ) : null}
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
    return items.slice(0, 20).map((item) => auditObjectList(item, L)).join("\n");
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
    "none observed": "report.value.noneObserved", none_observed: "report.value.noneObserved",
    "service validation": "report.value.serviceValidation", service_validation: "report.value.serviceValidation",
    "stage2 handoff": "report.value.stage2Handoff", stage2_handoff: "report.value.stage2Handoff",
  };
  return labels[normalized] ? L(labels[normalized]) : String(value ?? "—").replace(/_/g, " ");
}

function localizedNarrative(
  value: unknown,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
): string {
  return String(value ?? "")
    .replace(/stage2 handoff/gi, L("report.value.stage2Handoff"))
    .replace(/none observed/gi, L("report.value.noneObserved"))
    .replace(/service validation/gi, L("report.value.serviceValidation"));
}

function remediationText(item: Record<string, unknown>, L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string): string {
  const driver = String(item.driver || "").toLowerCase();
  const recommendation = String(item.recommendation || "").trim();
  const labels: Record<string, string> = {
    stage1_missing: "generated.completeWebSurfaceAssessmentForApprovedAssetsBeforeRemediationOrHostHandoff",
    exposure_signals: "generated.removePublicDebugConfigurationOrBackupEndpointsVerifyThatNoSecretsLeaked",
    admin_interfaces: "generated.protectAdminInterfacesWithStrongAuthenticationMfaAndSourceRestrictionsObtainExplicit",
    login_interfaces: "generated.reviewAuthenticationFlowRateLimitingLockoutSessionCookiesAndCredentialTestingPolicy",
    api_endpoints: "generated.inventoryApiSchemasAndAuthorizationBoundariesPreferNonDestructiveContractAndAccess",
    cdn_waf_origin: "generated.confirmOriginOwnershipAndAvoidDirectSharedCdnWafIpHandoffUntil",
  };
  const label = labels[driver];
  if (label) return L(label);
  if (recommendation === "Triage the candidate with its evidence refs, assign an owner, and require higher-grade proof before treating it as compromise.") {
    return L("generated.collectAdditionalEvidenceAndReviewTheNextStep");
  }
  return recommendation || L("generated.collectAdditionalEvidenceAndReviewTheNextStep");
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
        <span>{t("audit.shown", { shown: events.length, total: eventFeedStatus.totalEventCount || events.length })}</span>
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
          {eventFeedStatus.lastPollAt ? <span>{t("audit.lastUpdate")} {new Date(eventFeedStatus.lastPollAt).toLocaleTimeString()}</span> : null}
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
      <ol className="event-list">
        {events
          .slice(-12)
          .reverse()
          .map((event) => (
            <li key={event.event_id}>
              <strong>{eventLabel(event.event_type, L)}</strong>
              <span>{actorLabel(event.actor, L)}</span>
              <small>{new Date(event.created_at).toLocaleTimeString()}</small>
            </li>
          ))}
      </ol>
      {!events.length && <Empty>{t("audit.noEvents")}</Empty>}
    </Panel>
  );
}

export function EvidenceExplorerPanel({ evidenceRefs }: { evidenceRefs: EvidenceReference[] }) {
  const { locale, L } = useI18n();
  const stageCounts = evidenceRefs.reduce<Record<string, number>>((counts, ref) => {
    const stage = String(ref.stage || "unknown");
    counts[stage] = (counts[stage] || 0) + 1;
    return counts;
  }, {});
  const strongest = [...evidenceRefs].sort((left, right) => Number(right.confidence || 0) - Number(left.confidence || 0)).slice(0, 8);

  return (
    <Panel title={L("generated.evidenceExplorer")} eyebrow={L("generated.evidenceSummary")} span="span-4">
      <div className="summary-strip">
        <span>
          {evidenceRefs.length} {L("generated.refs.1fdab213")}
        </span>
        {Object.entries(stageCounts)
          .slice(0, 4)
          .map(([stage, count]) => (
            <span key={stage}>
              {stageLabel(stage, L)} {count}
            </span>
          ))}
      </div>
      {strongest.length ? (
        <div className="evidence-explorer-list">
          {strongest.map((ref) => (
            <article className="evidence-ref-card" key={ref.evidence_id}>
              <div>
                <strong>{evidenceTypeLabel(ref.evidence_type, L)}</strong>
                <small>{stageLabel(ref.stage, L)} · {targetBindingLabel(ref.target_binding, L)}</small>
              </div>
              <Badge tone={confidenceTone(ref.confidence)}>{Math.round(Number(ref.confidence || 0) * 100)}%</Badge>
              <AdvancedSection title={L("generated.referenceAndArtifact")} className="report-meta-details compact compact-advanced">
                <p className="muted">
                  Evidence {compact(ref.evidence_id, 26)}
                  <br />
                  {L("generated.artifact.4c07fe22")} {compact(ref.artifact_uri, 74)}
                  <br />
                  {L("generated.hash")} {compact(ref.artifact_hash || "-", 38)}
                </p>
              </AdvancedSection>
            </article>
          ))}
        </div>
      ) : (
        <Empty>{L("generated.noEvidenceYetAgentExecutionWillSummarizeEvidenceByStageTargetAnd")}</Empty>
      )}
    </Panel>
  );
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
  const labels: Record<string, string> = {
    tool_output: "generated.toolOutput",
    callback: "generated.callback",
    readback: "generated.targetReadback",
    session: "generated.session.6aaea388",
    screenshot: "generated.screenshot",
    http_response: "generated.httpResponse",
    before_after: "generated.beforeAfter",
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
  };
  if (labels[normalized]) return L(labels[normalized]);
  return value.replace(/_/g, " ");
}
