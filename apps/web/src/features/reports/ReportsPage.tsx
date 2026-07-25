import type { ComponentProps } from "react";
import { Button, List, Segmented, Space, Typography } from "antd";

import { AuditEventsPanel, EvidenceExplorerPanel, ReportPanel } from "../../components/report-audit-board";
import { AdvancedSection, WorkspaceOverview } from "../../components/product-workspace";
import type { EvidenceReference, Mission } from "../../types";
import { Badge, Panel } from "../../components/ui";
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
  reportReady,
  canDistillSkill,
  liveEventsEnabled,
  missions,
  selectedMissionId,
  reportScope,
  onReportScopeChange,
  onSelectReport,
  onOpenWorkspace,
  onDistillSkill,
  onRefresh,
  reportProps,
  auditEventsProps,
}: {
  L: (zh: string, en: string) => string;
  t: (key: string) => string;
  evidenceCount: number;
  evidenceRefs: EvidenceReference[];
  eventCount: number;
  reportReady: boolean;
  canDistillSkill: boolean;
  liveEventsEnabled: boolean;
  missions: Mission[];
  selectedMissionId: string;
  reportScope: "mission" | "engagement";
  onReportScopeChange: (scope: "mission" | "engagement") => void;
  onSelectReport: (mission: Mission) => Promise<unknown> | unknown;
  onOpenWorkspace?: (workspace: "cockpit" | "settings" | "runtime" | "assets" | "host" | "reports" | "knowledge" | "skills") => void;
  onDistillSkill: () => void;
  onRefresh: () => void;
  reportProps: ReportPanelProps;
  auditEventsProps: AuditEventsPanelProps;
}) {
  return (
    <>
      <WorkspaceOverview
        eyebrow={L("报告与证据", "Reports and evidence")}
        title={L("统一报告、证据和审计", "Unified reports, evidence and audit")}
        description={L(
          "报告按当前任务生成并展示 Markdown；审计事件用于追踪 Agent 决策、工具、人工确认和证据变更。",
          "Reports render Markdown for the current mission. Audit events track Agent decisions, tools, operator gates and evidence updates.",
        )}
        metrics={[
          { label: L("证据", "Evidence"), value: String(evidenceCount) },
          { label: L("事件", "Events"), value: String(eventCount) },
          { label: L("报告", "Report"), value: reportReady ? L("已生成", "Ready") : L("待生成", "Pending") },
          { label: L("实时", "Live"), value: liveEventsEnabled ? L("开启", "On") : L("暂停", "Paused") },
        ]}
        actions={
          <Space wrap>
            <Segmented
              value={reportScope}
              onChange={(value) => onReportScopeChange(value as "mission" | "engagement")}
              options={[
                { value: "mission", label: L("当前任务", "Current mission") },
                { value: "engagement", label: L("项目汇总", "Engagement summary") },
              ]}
            />
            <Button onClick={onRefresh}>{t("common.refresh")}</Button>
          </Space>
        }
      />
      <ReportsNextStepCard
        L={L}
        reportReady={reportReady}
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
      <ReportPanel {...reportProps} />
      <AdvancedSection
        title={L("证据与审计详情", "Evidence and audit details")}
        description={L("阅读报告时无需展开；仅在核查原始证据、事件和追溯关系时使用。", "Open only when inspecting raw evidence, events and provenance.")}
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
  L: (zh: string, en: string) => string;
  missions: Mission[];
  selectedMissionId: string;
  onSelectReport: (mission: Mission) => Promise<unknown> | unknown;
}) {
  const reportTasks = missions.filter((mission) => Boolean(mission.report_id));
  return (
    <Panel title={L("报告列表", "Reports")} eyebrow={L("按测试任务", "By test")} span="span-4" className="report-task-list-panel">
      <List
        className="report-task-list"
        dataSource={reportTasks}
        locale={{ emptyText: L("完成测试并形成证据后，报告会出现在这里。", "Reports appear here after a test produces evidence.") }}
        renderItem={(mission) => {
          const active = mission.mission_id === selectedMissionId;
          return (
            <List.Item key={mission.mission_id}>
              <Button
                type="text"
                block
                className={`report-task-row ${active ? "active" : ""}`}
                onClick={() => onSelectReport(mission)}
              >
                <span>
                  <Typography.Text strong>{compact(missionProductTitle(mission, L), 48)}</Typography.Text>
                  <Typography.Text type="secondary">
                    {mission.mission_type === "host_pentest" ? L("Host 深测", "Host pentest") : L("资产与 Web", "Assets & Web")} · {new Intl.DateTimeFormat(L("zh-CN", "en-US"), { dateStyle: "short", timeStyle: "short" }).format(new Date(mission.updated_at))}
                  </Typography.Text>
                </span>
                <Badge tone={active ? "ready" : "neutral"}>{active ? L("正在查看", "Viewing") : L("打开", "Open")}</Badge>
              </Button>
            </List.Item>
          );
        }}
      />
    </Panel>
  );
}

function ReportsNextStepCard({
  L,
  reportReady,
  canDistillSkill,
  evidenceCount,
  eventCount,
  onOpenWorkspace,
  onDistillSkill,
  onRefresh,
}: {
  L: (zh: string, en: string) => string;
  reportReady: boolean;
  canDistillSkill: boolean;
  evidenceCount: number;
  eventCount: number;
  onOpenWorkspace?: (workspace: "cockpit" | "settings" | "runtime" | "assets" | "host" | "reports" | "knowledge" | "skills") => void;
  onDistillSkill: () => void;
  onRefresh: () => void;
}) {
  if (reportReady) {
    return (
      <section className="panel span-12 task-next-step-card active">
        <div>
          <p className="eyebrow">{L("交付物已就绪", "Deliverable ready")}</p>
          <h3>{L("报告、证据和审计轨迹已汇总", "Report, evidence and audit trail are consolidated")}</h3>
          <p>{L("可以阅读 Markdown 报告，必要时展开证据附录和审计细节。", "Read the Markdown report and expand evidence appendix or audit details when needed.")}</p>
        </div>
        <Space wrap>
          <Button type="primary" onClick={onRefresh}>{L("刷新交付物", "Refresh deliverables")}</Button>
          <Button disabled={!canDistillSkill} onClick={onDistillSkill}>
            {canDistillSkill ? L("生成 Skill 草稿", "Generate Skill draft") : L("证据不足，暂不可沉淀", "Insufficient evidence")}
          </Button>
        </Space>
      </section>
    );
  }

  if (evidenceCount > 0) {
    return (
      <section className="panel span-12 task-next-step-card">
        <div>
          <p className="eyebrow">{L("证据已记录", "Evidence recorded")}</p>
          <h3>{L("已有证据，报告仍待生成或刷新", "Evidence exists; report is pending or needs refresh")}</h3>
          <p>{L(`当前有 ${evidenceCount} 条证据和 ${eventCount} 条审计事件，可刷新报告或回到 Host 补齐证据缺口。`, `${evidenceCount} evidence item(s) and ${eventCount} audit event(s) exist. Refresh the report or return to Host to close evidence gaps.`)}</p>
        </div>
        <Space wrap>
          <Button type="primary" onClick={onRefresh}>{L("刷新报告", "Refresh report")}</Button>
          <Button onClick={() => onOpenWorkspace?.("host")}>{L("回到 Host 深测", "Back to Host")}</Button>
        </Space>
      </section>
    );
  }

  return (
    <section className="panel span-12 task-next-step-card warn">
      <div>
        <p className="eyebrow">{L("等待证据", "Waiting for evidence")}</p>
        <h3>{L("先推进 Agent 任务获取可判定证据", "Advance the Agent task to collect judgeable evidence")}</h3>
        <p>{L("报告不会把尝试行为当成成功结论；需要目标绑定、工具观察或 Evidence Judge 可判定的证据。", "The report will not treat attempts as success; it needs target-bound observations or Evidence Judge-ready evidence.")}</p>
      </div>
      <Space wrap>
        <Button type="primary" onClick={() => onOpenWorkspace?.("cockpit")}>{L("回到 Agent", "Back to Agent")}</Button>
        <Button onClick={() => onOpenWorkspace?.("assets")}>{L("查看资产阶段", "Review assets")}</Button>
      </Space>
    </section>
  );
}
