import { useCallback, useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";

import { api } from "../../api";
import type { ComponentProps } from "react";
import { Button, Segmented, Space, Tabs } from "antd";

import { AuditEventsPanel, EvidenceExplorerPanel, ReportPanel } from "../../components/report-audit-board";
import { ReportLifecyclePanel } from "../../components/report-lifecycle-panel";
import { RuntimeV3RunsPanel } from "../../components/runtime-v3-runs-panel";
import { TaskScopeSwitcher } from "../../components/task-scope-switcher";
import { WorkspaceOverview } from "../../components/product-workspace";
import { netsecQueryKeys } from "../../product/query-keys";
import type { EventListResponse, EvidenceReference, Mission, ReportResponse } from "../../types";

type ReportPanelProps = ComponentProps<typeof ReportPanel>;
type AuditEventsPanelProps = ComponentProps<typeof AuditEventsPanel>;

export function ReportsPage({
  L,
  t,
  evidenceCount,
  evidenceRefs,
  allEvidenceRefs,
  eventCount,
  reportStatus,
  canDistillSkill,
  liveEventsEnabled,
  missions,
  selectedMissionId,
  currentEngagementId,
  selectedConversationId,
  responseLanguage,
  reportScope,
  onReportScopeChange,
  onSelectReport,
  onOpenWorkspace,
  onDistillSkill,
  onRefresh,
  onSelectMission,
  onSelectEngagement,
  reportProps,
  auditEventsProps,
}: {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  t: (key: string) => string;
  evidenceCount: number;
  evidenceRefs: EvidenceReference[];
  allEvidenceRefs?: EvidenceReference[];
  eventCount: number;
  reportStatus: ReportResponse["lifecycle_status"] | null;
  canDistillSkill: boolean;
  liveEventsEnabled: boolean;
  missions: Mission[];
  selectedMissionId: string;
  currentEngagementId: string;
  selectedConversationId: string;
  responseLanguage: string;
  reportScope: "mission" | "engagement";
  onReportScopeChange: (scope: "mission" | "engagement") => void;
  onSelectReport: (mission: Mission) => Promise<unknown> | unknown;
  onOpenWorkspace?: (workspace: "cockpit" | "settings" | "runtime" | "assets" | "host" | "reports" | "knowledge" | "skills") => void;
  onDistillSkill: () => void;
  onRefresh: () => void;
  onSelectMission: (mission: { mission_id: string; mission_type: string; title: string; engagement_id?: string; primary_conversation_id?: string }) => void;
  onSelectEngagement: (engagementId: string) => void;
  reportProps: ReportPanelProps;
  auditEventsProps: AuditEventsPanelProps;
}) {
  const [selectedLifecycleReport, setSelectedLifecycleReport] = useState<ReportResponse | null>(null);
  useEffect(() => setSelectedLifecycleReport(null), [reportScope, selectedMissionId, selectedConversationId]);
  const selectLifecycleReport = useCallback((report: ReportResponse | null) => setSelectedLifecycleReport(report), []);
  const liveReport = reportProps.report;
  // A citation in the document is a reference to an entry the evidence browser shows (both
  // number from the map the backend publishes), so following one switches to that tab and
  // points the browser at the entry instead of asking the reader to find it by hand.
  const [activeTab, setActiveTab] = useState("report");
  const [focusEvidenceNumber, setFocusEvidenceNumber] = useState<number | null>(null);
  const openEvidence = useCallback((number: number) => {
    setFocusEvidenceNumber(number);
    setActiveTab("audit");
  }, []);
  return (
    <>
      <WorkspaceOverview
        eyebrow={L("generated.reportsAndEvidence")}
        title={L("generated.unifiedReportsEvidenceAndAudit")}
        description={L("generated.reportsRenderMarkdownForTheCurrentMissionAuditEventsTrackAgentDecisions")}
        metrics={[
          { label: L("generated.evidence.fe46ceba"), value: String(evidenceCount) },
          { label: L("generated.events.7bb07662"), value: String(eventCount) },
          {
            label: L("generated.report"),
            value: reportStatus
              ? reportStatus === "live_summary"
                ? L("report.lifecycle.live")
                : L(`report.lifecycle.status.${reportStatus}`)
              : L("generated.pending.2a260e0f"),
          },
          { label: L("generated.live"), value: liveEventsEnabled ? L("generated.on.c6399adc") : L("generated.paused.af6dad97") },
        ]}
        actions={
          <Space wrap>
            <Segmented
              value={reportScope}
              onChange={(value) => onReportScopeChange(value as "mission" | "engagement")}
              options={[
                { value: "mission", label: L("generated.currentMission") },
                { value: "engagement", label: L("generated.engagementSummary") },
              ]}
            />
            <Button onClick={onRefresh}>{t("common.refresh")}</Button>
          </Space>
        }
      />
      <TaskScopeSwitcher
        selectedMissionId={selectedMissionId}
        selectedEngagementId={currentEngagementId}
        onSelectMission={onSelectMission}
        onSelectEngagement={onSelectEngagement}
      />

      {currentEngagementId ? (
        <section aria-label="Runtime V3 reports">
          <RuntimeV3RunsPanel
            engagementId={currentEngagementId}
            showComposer={false}
          />
        </section>
      ) : null}

      <Tabs
        className="report-view-tabs span-12"
        destroyOnHidden
        activeKey={activeTab}
        onChange={setActiveTab}
        items={[
          {
            key: "report",
            label: L("generated.testReport"),
            children: (
              <ResultsReportTab
                engagementId={currentEngagementId}
                missionId={selectedMissionId}
                conversationId={selectedConversationId}
                reportScope={reportScope}
                responseLanguage={responseLanguage}
                onOpenEvidence={openEvidence}
              />
            ),
          },
          {
            key: "audit",
            label: L("generated.reportAuditDetails"),
            children: (
              <AuditReportTab
                engagementId={currentEngagementId}
                missionId={selectedMissionId}
                conversationId={selectedConversationId}
                reportScope={reportScope}
                responseLanguage={responseLanguage}
                evidenceRefs={evidenceRefs}
                allEvidenceRefs={allEvidenceRefs}
                auditEventsProps={auditEventsProps}
                focusEvidenceNumber={focusEvidenceNumber}
                onOpenEvidence={openEvidence}
              />
            ),
          },
        ]}
      />
    </>
  );
}

function ResultsReportTab({
  engagementId,
  missionId,
  conversationId,
  reportScope,
  responseLanguage,
  onOpenEvidence,
}: {
  engagementId: string;
  missionId: string;
  conversationId: string;
  reportScope: "mission" | "engagement";
  responseLanguage: string;
  onOpenEvidence?: (number: number) => void;
}) {
  const effectiveScope: "mission" | "engagement" = reportScope === "engagement" || !missionId ? "engagement" : "mission";
  const [selected, setSelected] = useState<ReportResponse | null>(null);
  const target = effectiveScope === "engagement" ? engagementId : missionId;
  const latestReportKey = effectiveScope === "engagement"
    ? netsecQueryKeys.engagement.report(engagementId, responseLanguage)
    : netsecQueryKeys.mission.report(missionId, conversationId, responseLanguage);
  const latestQuery = useQuery({
    queryKey: latestReportKey,
    queryFn: () => (
      effectiveScope === "engagement"
        ? api.report(engagementId, { language: responseLanguage, view: "latest", kind: "results" })
        : api.missionReport(missionId, {
            engagementId,
            language: responseLanguage,
            conversationId,
            view: "latest",
            kind: "results",
          })
    ) as Promise<ReportResponse>,
    enabled: Boolean(target),
    staleTime: 30_000,
  });
  const liveQuery = useQuery({
    queryKey: [...latestReportKey, "live"],
    queryFn: () => (
      effectiveScope === "engagement"
        ? api.report(engagementId, { language: responseLanguage, view: "live", kind: "results" })
        : api.missionReport(missionId, {
            engagementId,
            language: responseLanguage,
            conversationId,
            view: "live",
            kind: "results",
          })
    ) as Promise<ReportResponse>,
    enabled: Boolean(target)
      && latestQuery.data !== undefined
      && latestQuery.data.lifecycle_status !== "live_summary"
      && !latestQuery.data.is_source_current,
    staleTime: 30_000,
  });
  useEffect(() => {
    setSelected(null);
  }, [effectiveScope, engagementId, missionId, conversationId, responseLanguage]);
  // F57: readings come from the live view. When no persisted revision exists,
  // ``latest`` *is`` the live summary, so the tab does not issue a second
  // report build merely to read the same metrics.
  const liveMetrics = (
    latestQuery.data?.lifecycle_status === "live_summary"
    || latestQuery.data?.is_source_current
  )
    ? (latestQuery.data.metrics as Record<string, string | number | boolean> | undefined) || null
    : (liveQuery.data?.metrics as Record<string, string | number | boolean> | undefined) || null;
  // F56: readings are still shown when the model has not written prose. The
  // latest query is shared with the console-level report query.
  const report = selected || latestQuery.data || null;
  return (
    <div className="report-tab-grid">
      <ReportLifecyclePanel
        engagementId={engagementId}
        missionId={missionId}
        conversationId={conversationId}
        reportScope={reportScope}
        responseLanguage={responseLanguage}
        liveReport={report}
        onSelectReport={setSelected}
        reportKind="results"
      />
      <ReportPanel
        {...({ report, responseLanguage, readingsMetrics: liveMetrics } as ReportPanelProps)}
        onOpenEvidence={onOpenEvidence}
        report={report}
        group="report"
        exportScope={{ kind: effectiveScope, id: effectiveScope === "mission" ? missionId : engagementId }}
      />
    </div>
  );
}


function AuditReportTab({
  engagementId,
  missionId,
  conversationId,
  reportScope,
  responseLanguage,
  evidenceRefs,
  allEvidenceRefs,
  auditEventsProps,
  focusEvidenceNumber,
  onOpenEvidence,
}: {
  engagementId: string;
  missionId: string;
  conversationId: string;
  reportScope: "mission" | "engagement";
  responseLanguage: string;
  evidenceRefs: EvidenceReference[];
  allEvidenceRefs?: EvidenceReference[];
  auditEventsProps: AuditEventsPanelProps;
  focusEvidenceNumber?: number | null;
  onOpenEvidence?: (number: number) => void;
}) {
  const effectiveScope: "mission" | "engagement" = reportScope === "engagement" || !missionId ? "engagement" : "mission";
  const [latest, setLatest] = useState<ReportResponse | null>(null);
  const [selected, setSelected] = useState<ReportResponse | null>(null);
  useEffect(() => {
    let alive = true;
    const target = effectiveScope === "engagement" ? engagementId : missionId;
    setLatest(null);
    setSelected(null);
    if (!target) {
      return () => {
        alive = false;
      };
    }
    const load =
      effectiveScope === "engagement"
        ? (api.report(engagementId, { language: responseLanguage, view: "latest", kind: "audit" }) as Promise<ReportResponse>)
        : (api.missionReport(missionId, {
            engagementId,
            language: responseLanguage,
            conversationId,
            view: "latest",
            kind: "audit",
          }) as Promise<ReportResponse>);
    load
      .then((data) => {
        // Same as the results tab (F56): metrics without prose are still a report.
        if (alive && data && (data.markdown || (data.sections || []).length || Object.keys(data.metrics || {}).length)) {
          setLatest(data as ReportResponse);
        }
      })
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, [effectiveScope, engagementId, missionId, conversationId, responseLanguage]);
  // The audit tab is lazy; fetch a bounded event page here instead of relying
  // on the global events query (which is now cockpit-only to keep the report
  // first paint fast for large projects).
  const auditEventsQuery = useQuery({
    queryKey: ["reports", "audit-events", engagementId, missionId, reportScope],
    queryFn: () =>
      api.events(engagementId, {
        limit: 20,
        latest: true,
      }) as Promise<EventListResponse>,
    enabled: Boolean(engagementId),
    staleTime: 30_000,
  });
  // The material index is computed from all tool envelopes (same source the
  // Report Writer uses), so the evidence explorer can show tool/method/URL/
  // summary even for evidence whose events are outside the 500-event window.
  const evidenceIndexQuery = useQuery({
    queryKey: ["reports", "evidence-index", engagementId],
    queryFn: () => api.evidenceMaterialIndex(engagementId),
    enabled: Boolean(engagementId),
    staleTime: 60_000,
  });
  const report = selected || latest || null;
  return (
    <div className="report-tab-grid">
      <ReportLifecyclePanel
        engagementId={engagementId}
        missionId={missionId}
        conversationId={conversationId}
        reportScope={reportScope}
        responseLanguage={responseLanguage}
        liveReport={report}
        onSelectReport={setSelected}
        reportKind="audit"
      />
      <ReportPanel
        {...({ report, responseLanguage } as ReportPanelProps)}
        report={report}
        group="audit"
        onOpenEvidence={onOpenEvidence}
        exportScope={{ kind: effectiveScope, id: effectiveScope === "mission" ? missionId : engagementId }}
      />
      <div className="report-audit-side">
        <EvidenceExplorerPanel
          evidenceRefs={evidenceRefs}
          allEvidenceRefs={allEvidenceRefs}
          engagementId={engagementId}
          focusNumber={focusEvidenceNumber ?? null}
          events={auditEventsQuery.data?.events || []}
          evidenceIndex={evidenceIndexQuery.data?.entries || {}}
        />
        <AuditEventsPanel
          {...auditEventsProps}
          events={auditEventsQuery.data?.events || []}
        />
      </div>
    </div>
  );
}

