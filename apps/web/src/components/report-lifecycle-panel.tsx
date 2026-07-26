import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, Button, Popconfirm, Skeleton, Space, Typography } from "antd";
import { CheckCircleOutlined, FileAddOutlined, SendOutlined } from "@ant-design/icons";

import { api } from "../api";
import { useI18n } from "../i18n";
import { netsecQueryKeys } from "../product/query-keys";
import type { ReportLifecycleListResponse, ReportLifecycleRevision, ReportResponse } from "../types";
import { compact } from "../ui-format";
import { Badge, Empty, Panel } from "./ui";

type ReportScope = "mission" | "engagement";

export function ReportLifecyclePanel({
  engagementId,
  missionId,
  conversationId,
  reportScope,
  responseLanguage,
  liveReport,
  onSelectReport,
}: {
  engagementId: string;
  missionId: string;
  conversationId: string;
  reportScope: ReportScope;
  responseLanguage: string;
  liveReport: ReportResponse | null;
  onSelectReport: (report: ReportResponse | null) => void;
}) {
  const { L } = useI18n();
  const queryClient = useQueryClient();
  const [selectedReportId, setSelectedReportId] = useState("");
  const [error, setError] = useState("");
  const scopeReady = reportScope === "engagement" ? Boolean(engagementId) : Boolean(missionId && conversationId);
  const lifecycleKey = reportScope === "engagement"
    ? netsecQueryKeys.engagement.reportLifecycle(engagementId, responseLanguage)
    : netsecQueryKeys.mission.reportLifecycle(missionId, conversationId, responseLanguage);

  const lifecycle = useQuery({
    queryKey: lifecycleKey,
    queryFn: () => (
      reportScope === "engagement"
        ? api.engagementReports(engagementId, responseLanguage)
        : api.missionReports(missionId, conversationId, responseLanguage)
    ) as Promise<ReportLifecycleListResponse>,
    enabled: scopeReady,
  });
  const persistedReport = useQuery({
    queryKey: ["netsec", "reports", selectedReportId],
    queryFn: () => api.persistedReport(selectedReportId) as Promise<ReportResponse>,
    enabled: Boolean(selectedReportId),
  });

  useEffect(() => {
    if (persistedReport.data) onSelectReport(persistedReport.data);
  }, [onSelectReport, persistedReport.data]);

  const invalidate = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: lifecycleKey }),
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.missions }),
      engagementId
        ? queryClient.invalidateQueries({ queryKey: netsecQueryKeys.engagement.root(engagementId) })
        : Promise.resolve(),
      missionId
        ? queryClient.invalidateQueries({ queryKey: netsecQueryKeys.mission.root(missionId) })
        : Promise.resolve(),
    ]);
  };

  const createDraft = useMutation({
    mutationFn: () => {
      const body = { actor_id: "operator", response_language: responseLanguage, conversation_id: conversationId };
      return (reportScope === "engagement"
        ? api.createEngagementReportDraft(engagementId, body)
        : api.createMissionReportDraft(missionId, body)) as Promise<ReportResponse>;
    },
    onSuccess: async (report) => {
      setError("");
      setSelectedReportId(report.report_id);
      onSelectReport(report);
      await invalidate();
    },
    onError: (reason) => setError((reason as Error).message),
  });
  const submit = useMutation({
    mutationFn: (reportId: string) => api.submitReport(reportId, { actor_id: "operator" }) as Promise<ReportResponse>,
    onSuccess: async (report) => {
      setError("");
      setSelectedReportId(report.report_id);
      onSelectReport(report);
      await invalidate();
    },
    onError: (reason) => setError((reason as Error).message),
  });
  const finalize = useMutation({
    mutationFn: (reportId: string) => api.finalizeReport(reportId, { actor_id: "operator" }) as Promise<ReportResponse>,
    onSuccess: async (report) => {
      setError("");
      setSelectedReportId(report.report_id);
      onSelectReport(report);
      await invalidate();
    },
    onError: (reason) => setError((reason as Error).message),
  });

  const revisions = useMemo(() => lifecycle.data?.revisions || [], [lifecycle.data?.revisions]);
  const busy = createDraft.isPending || submit.isPending || finalize.isPending;

  return (
    <Panel title={L("report.lifecycle.title")} eyebrow={L("report.lifecycle.eyebrow")} span="span-4">
      <Space wrap className="button-row">
        <Button
          type={!selectedReportId ? "primary" : "default"}
          onClick={() => {
            setSelectedReportId("");
            onSelectReport(null);
          }}
          disabled={!liveReport}
        >
          {L("report.lifecycle.live")}
        </Button>
        <Button
          icon={<FileAddOutlined />}
          onClick={() => createDraft.mutate()}
          loading={createDraft.isPending}
          disabled={!scopeReady || !liveReport || busy}
        >
          {L("report.lifecycle.createDraft")}
        </Button>
      </Space>
      {error ? <Alert type="error" showIcon message={L("report.lifecycle.actionFailed")} description={error} /> : null}
      {lifecycle.isError ? (
        <Alert type="error" showIcon message={L("report.lifecycle.loadFailed")} description={(lifecycle.error as Error).message} />
      ) : null}
      {lifecycle.isLoading ? <Skeleton className="report-lifecycle-loading" active title={false} paragraph={{ rows: 2 }} /> : null}
      {!lifecycle.isLoading && !revisions.length ? <Empty>{L("report.lifecycle.empty")}</Empty> : null}
      {!lifecycle.isLoading && revisions.length ? (
        <div className="report-lifecycle-list" role="list">
          {revisions.map((revision: ReportLifecycleRevision) => {
          const selected = selectedReportId === revision.report_id;
          return (
            <div
              key={revision.report_id}
              role="listitem"
              className="report-lifecycle-item"
            >
              <Button
                type="text"
                block
                className={`report-lifecycle-row ${selected ? "active" : ""}`}
                onClick={() => setSelectedReportId(revision.report_id)}
              >
                <span>
                  <Typography.Text strong>{L("report.lifecycle.revision", { revision: revision.revision })}</Typography.Text>
                  <Typography.Text type="secondary">{compact(revision.created_at, 19)}</Typography.Text>
                </span>
                <Badge tone={reportLifecycleTone(revision.status)}>{L(`report.lifecycle.status.${revision.status}`)}</Badge>
              </Button>
              <div className="report-lifecycle-actions">
                {revision.status === "draft" ? (
                  <Button
                    type="link"
                    size="small"
                    icon={<SendOutlined />}
                    onClick={() => submit.mutate(revision.report_id)}
                    disabled={busy}
                  >
                    {L("report.lifecycle.submit")}
                  </Button>
                ) : revision.status === "in_review" ? (
                  <Popconfirm
                    title={L("report.lifecycle.finalizeConfirm")}
                    onConfirm={() => finalize.mutate(revision.report_id)}
                  >
                    <Button type="link" size="small" icon={<CheckCircleOutlined />} disabled={busy}>
                      {L("report.lifecycle.finalize")}
                    </Button>
                  </Popconfirm>
                ) : null}
              </div>
            </div>
          );
          })}
        </div>
      ) : null}
    </Panel>
  );
}

function reportLifecycleTone(status: ReportLifecycleRevision["status"]): string {
  if (status === "final") return "ok";
  if (status === "in_review") return "warn";
  if (status === "superseded") return "neutral";
  return "ready";
}
