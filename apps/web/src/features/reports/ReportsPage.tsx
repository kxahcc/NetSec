import { useCallback, useEffect, useState } from "react";
import type { ComponentProps } from "react";
import { Button, Segmented, Space, Tabs, Typography } from "antd";

import { AuditEventsPanel, EvidenceExplorerPanel, ReportPanel } from "../../components/report-audit-board";
import { ReportLifecyclePanel } from "../../components/report-lifecycle-panel";
import { TaskScopeSwitcher } from "../../components/task-scope-switcher";
import { AdvancedSection, WorkspaceOverview } from "../../components/product-workspace";
import type { EvidenceReference, Mission, ReportResponse } from "../../types";
import { Badge, Empty, Panel } from "../../components/ui";
import { compact } from "../../ui-format";
import { missionProductTitle } from "../../product/mission-presentation";

type ReportPanelProps = ComponentProps<typeof ReportPanel>;
type AuditEventsPanelProps = ComponentProps<typeof AuditEventsPanel>;

export function ReportsPage({
  L,
  t,
  evidenceCount,
  evidenceRefs,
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
      <ReportsNextStepCard
        L={L}
        reportStatus={reportStatus}
        canDistillSkill={canDistillSkill}
        evidenceCount={evidenceCount}
        eventCount={eventCount}
        onOpenWorkspace={onOpenWorkspace}
        onDistillSkill={onDistillSkill}
        onRefresh={onRefresh}
      />
      <ReportTaskList
        L={L}
        missions={missions}
        selectedMissionId={selectedMissionId}
        onSelectReport={onSelectReport}
      />
      <ReportLifecyclePanel
        engagementId={currentEngagementId}
        missionId={selectedMissionId}
        conversationId={selectedConversationId}
        reportScope={reportScope}
        responseLanguage={responseLanguage}
        liveReport={liveReport}
        onSelectReport={selectLifecycleReport}
      />
      <TaskScopeSwitcher
        selectedMissionId={selectedMissionId}
        onSelectMission={onSelectMission}
        selectedEngagementId={currentEngagementId}
        onSelectEngagement={onSelectEngagement}
      />
      <Tabs
        className="report-view-tabs span-12"
        items={[
          { key: "report", label: L("generated.testReport"), children: <ReportPanel {...reportProps} report={selectedLifecycleReport || liveReport} group="report" /> },
          { key: "audit", label: L("generated.reportAuditDetails"), children: <ReportPanel {...reportProps} report={selectedLifecycleReport || liveReport} group="audit" /> },
        ]}
      />
      <AdvancedSection
        title={L("generated.evidenceAndAuditDetails")}
        description={L("generated.openOnlyWhenInspectingRawEvidenceEventsAndProvenance")}
        className="span-12"
      >
        <EvidenceExplorerPanel evidenceRefs={evidenceRefs} />
        <AuditEventsPanel {...auditEventsProps} />
      </AdvancedSection>
    </>
  );
}

function ReportTaskList({
  L,
  missions,
  selectedMissionId,
  onSelectReport,
}: {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  missions: Mission[];
  selectedMissionId: string;
  onSelectReport: (mission: Mission) => Promise<unknown> | unknown;
}) {
  const reportTasks = missions.filter((mission) => mission.report_id && mission.report_status === "final");
  return (
    <Panel title={L("generated.reports.a2efd8fd")} eyebrow={L("generated.byTest")} span="span-6" className="report-task-list-panel">
      {!reportTasks.length ? <Empty>{L("report.lifecycle.noPublished")}</Empty> : null}
      {reportTasks.length ? (
        <div className="report-task-list" role="list">
          {reportTasks.map((mission) => {
          const active = mission.mission_id === selectedMissionId;
          return (
            <div key={mission.mission_id} role="listitem">
              <Button
                type="text"
                block
                className={`report-task-row ${active ? "active" : ""}`}
                onClick={() => onSelectReport(mission)}
              >
                <span>
                  <Typography.Text strong>{compact(missionProductTitle(mission, L), 48)}</Typography.Text>
                  <Typography.Text type="secondary">
                    {mission.mission_type === "host_pentest" ? L("generated.hostPentest") : L("generated.assetsWeb")} · {new Intl.DateTimeFormat(L("generated.enUs"), { dateStyle: "short", timeStyle: "short" }).format(new Date(mission.updated_at))}
                  </Typography.Text>
                </span>
                <Badge tone={mission.report_status === "final" ? "ok" : active ? "ready" : "neutral"}>
                  {mission.report_status ? L(`report.lifecycle.status.${mission.report_status}`) : L("generated.open")}
                </Badge>
              </Button>
            </div>
          );
          })}
        </div>
      ) : null}
    </Panel>
  );
}

function ReportsNextStepCard({
  L,
  reportStatus,
  canDistillSkill,
  evidenceCount,
  eventCount,
  onOpenWorkspace,
  onDistillSkill,
  onRefresh,
}: {
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;
  reportStatus: ReportResponse["lifecycle_status"] | null;
  canDistillSkill: boolean;
  evidenceCount: number;
  eventCount: number;
  onOpenWorkspace?: (workspace: "cockpit" | "settings" | "runtime" | "assets" | "host" | "reports" | "knowledge" | "skills") => void;
  onDistillSkill: () => void;
  onRefresh: () => void;
}) {
  if (reportStatus === "final") {
    return (
      <section className="panel span-12 task-next-step-card active">
        <div>
          <p className="eyebrow">{L("generated.deliverableReady")}</p>
          <h3>{L("generated.reportEvidenceAndAuditTrailAreConsolidated")}</h3>
          <p>{L("generated.readTheMarkdownReportAndExpandEvidenceAppendixOrAuditDetailsWhen")}</p>
        </div>
        <Space wrap>
          <Button type="primary" onClick={onRefresh}>{L("generated.refreshDeliverables")}</Button>
          <Button disabled={!canDistillSkill} onClick={onDistillSkill}>
            {canDistillSkill ? L("generated.generateSkillDraft") : L("generated.insufficientEvidence")}
          </Button>
        </Space>
      </section>
    );
  }

  if (reportStatus === "draft" || reportStatus === "in_review") {
    return (
      <section className="panel span-12 task-next-step-card active">
        <div>
          <p className="eyebrow">{L(`report.lifecycle.status.${reportStatus}`)}</p>
          <h3>{L("report.lifecycle.persistedReadyTitle")}</h3>
          <p>{L("report.lifecycle.persistedReadyDescription")}</p>
        </div>
        <Space wrap>
          <Button type="primary" onClick={onRefresh}>{L("generated.refreshReport")}</Button>
          <Button disabled={!canDistillSkill} onClick={onDistillSkill}>
            {canDistillSkill ? L("generated.generateSkillDraft") : L("generated.insufficientEvidence")}
          </Button>
        </Space>
      </section>
    );
  }

  if (reportStatus === "live_summary") {
    return (
      <section className="panel span-12 task-next-step-card">
        <div>
          <p className="eyebrow">{L("report.lifecycle.live")}</p>
          <h3>{L("report.lifecycle.liveReadyTitle")}</h3>
          <p>{L("report.lifecycle.liveReadyDescription")}</p>
        </div>
        <Space wrap>
          <Button type="primary" onClick={onRefresh}>{L("generated.refreshReport")}</Button>
          <Button disabled={!canDistillSkill} onClick={onDistillSkill}>
            {canDistillSkill ? L("generated.generateSkillDraft") : L("generated.insufficientEvidence")}
          </Button>
        </Space>
      </section>
    );
  }

  if (evidenceCount > 0) {
    return (
      <section className="panel span-12 task-next-step-card">
        <div>
          <p className="eyebrow">{L("generated.evidenceRecorded")}</p>
          <h3>{L("generated.evidenceExistsReportIsPendingOrNeedsRefresh")}</h3>
          <p>{L("generated.evidenceItemSAndAuditEventSExistRefreshTheReportOr", { value1: evidenceCount, value2: eventCount })}</p>
        </div>
        <Space wrap>
          <Button type="primary" onClick={onRefresh}>{L("generated.refreshReport")}</Button>
          <Button onClick={() => onOpenWorkspace?.("host")}>{L("generated.backToHost")}</Button>
        </Space>
      </section>
    );
  }

  return (
    <section className="panel span-12 task-next-step-card warn">
      <div>
        <p className="eyebrow">{L("generated.waitingForEvidence")}</p>
        <h3>{L("generated.advanceTheAgentTaskToCollectJudgeableEvidence")}</h3>
        <p>{L("generated.theReportWillNotTreatAttemptsAsSuccessItNeedsTargetBound")}</p>
      </div>
      <Space wrap>
        <Button type="primary" onClick={() => onOpenWorkspace?.("cockpit")}>{L("generated.backToAgent")}</Button>
        <Button onClick={() => onOpenWorkspace?.("assets")}>{L("generated.reviewAssets")}</Button>
      </Space>
    </section>
  );
}
