import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, Button, Popconfirm, Skeleton, Space, Tooltip, Typography } from "antd";
import { CheckCircleOutlined, DeleteOutlined, FileAddOutlined, SendOutlined, UndoOutlined } from "@ant-design/icons";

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
  reportKind = "results",
}: {
  engagementId: string;
  missionId: string;
  conversationId: string;
  reportScope: ReportScope;
  responseLanguage: string;
  liveReport: ReportResponse | null;
  onSelectReport: (report: ReportResponse | null) => void;
  reportKind?: "results" | "audit";
}) {
  const { L } = useI18n();
  const queryClient = useQueryClient();
  const otherLanguage = responseLanguage === "zh-CN" ? "en-US" : "zh-CN";
  const [selectedReportId, setSelectedReportId] = useState("");
  const [error, setError] = useState("");
  const scopeReady = reportScope === "engagement" ? Boolean(engagementId) : Boolean(missionId && conversationId);
  const lifecycleKey = reportScope === "engagement"
    ? netsecQueryKeys.engagement.reportLifecycle(engagementId, responseLanguage, reportKind)
    : netsecQueryKeys.mission.reportLifecycle(missionId, conversationId, responseLanguage, reportKind);

  const lifecycle = useQuery({
    queryKey: lifecycleKey,
    queryFn: () => (
      reportScope === "engagement"
        ? api.engagementReports(engagementId, responseLanguage, reportKind)
        : api.missionReports(missionId, conversationId, responseLanguage, reportKind)
    ) as Promise<ReportLifecycleListResponse>,
    enabled: scopeReady,
  });
  // Auto-generated drafts are persisted under the document language chosen at
  // creation time (the daemon uses en-US).  Query the other language as well
  // and merge, so the review panel never shows "no drafts" just because the
  // operator switched the UI language.
  const lifecycleKeyOther = reportScope === "engagement"
    ? netsecQueryKeys.engagement.reportLifecycle(engagementId, otherLanguage, reportKind)
    : netsecQueryKeys.mission.reportLifecycle(missionId, conversationId, otherLanguage, reportKind);
  const lifecycleOther = useQuery({
    queryKey: lifecycleKeyOther,
    queryFn: () => (
      reportScope === "engagement"
        ? api.engagementReports(engagementId, otherLanguage, reportKind)
        : api.missionReports(missionId, conversationId, otherLanguage, reportKind)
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
      queryClient.invalidateQueries({ queryKey: lifecycleKeyOther }),
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.missions }),
      engagementId
        ? queryClient.invalidateQueries({ queryKey: netsecQueryKeys.engagement.root(engagementId) })
        : Promise.resolve(),
      missionId
        ? queryClient.invalidateQueries({ queryKey: netsecQueryKeys.mission.root(missionId) })
        : Promise.resolve(),
    ]);
  };

  const patchLifecycleCache = (report: ReportResponse) => {
    const patch = (old: ReportLifecycleListResponse | undefined) => {
      if (!old) return old;
      return {
        ...old,
        revisions: old.revisions.map((revision) =>
          revision.report_id === report.report_id
            ? {
                ...revision,
                status: report.lifecycle_status,
                submitted_at: report.submitted_at,
                reviewed_at: report.reviewed_at,
                finalized_at: report.finalized_at,
              }
            : revision,
        ),
      };
    };
    queryClient.setQueryData(lifecycleKey, patch);
    queryClient.setQueryData(lifecycleKeyOther, patch);
  };

  const generateReport = useMutation({
    mutationFn: () => api.runReportWriter(engagementId, { actor_id: "operator" }) as Promise<{ status: string }>,
    onSuccess: async () => {
      setError("");
      void invalidate();
    },
    onError: (reason) => setError((reason as Error).message),
  });
  const createDraft = useMutation({
    mutationFn: () => {
      const body = { actor_id: "operator", response_language: responseLanguage, conversation_id: conversationId, report_kind: reportKind };
      return (reportScope === "engagement"
        ? api.createEngagementReportDraft(engagementId, body)
        : api.createMissionReportDraft(missionId, body)) as Promise<ReportResponse>;
    },
    onSuccess: async (report) => {
      setError("");
      setSelectedReportId(report.report_id);
      onSelectReport(report);
      void invalidate();
    },
    onError: (reason) => setError((reason as Error).message),
  });
  const submit = useMutation({
    mutationFn: (reportId: string) => api.submitReport(reportId, { actor_id: "operator" }) as Promise<ReportResponse>,
    onSuccess: async (report) => {
      setError("");
      setSelectedReportId(report.report_id);
      onSelectReport(report);
      patchLifecycleCache(report);
      void invalidate();
    },
    onError: (reason) => setError((reason as Error).message),
  });
  const finalize = useMutation({
    mutationFn: (reportId: string) => api.finalizeReport(reportId, { actor_id: "operator" }) as Promise<ReportResponse>,
    onSuccess: async (report) => {
      setError("");
      setSelectedReportId(report.report_id);
      onSelectReport(report);
      patchLifecycleCache(report);
      void invalidate();
    },
    onError: (reason) => setError((reason as Error).message),
  });
  const reopen = useMutation({
    mutationFn: (reportId: string) => api.reopenReport(reportId, { actor_id: "operator" }) as Promise<ReportResponse>,
    onSuccess: async (report) => {
      setError("");
      setSelectedReportId(report.report_id);
      onSelectReport(report);
      patchLifecycleCache(report);
      void invalidate();
    },
    onError: (reason) => setError((reason as Error).message),
  });
  const removeRevision = useMutation({
    mutationFn: (reportId: string) => api.deleteReportRevision(reportId, { actor_id: "operator" }) as Promise<ReportResponse>,
    onSuccess: async (report) => {
      setError("");
      setSelectedReportId("");
      onSelectReport(null);
      void invalidate();
    },
    onError: (reason) => setError((reason as Error).message),
  });

  const revisions = useMemo(() => {
    const seen = new Set<string>();
    const rows: ReportLifecycleRevision[] = [];
    for (const item of [
      ...(lifecycle.data?.revisions || []),
      ...(lifecycleOther.data?.revisions || []),
    ]) {
      if (seen.has(item.report_id)) continue;
      seen.add(item.report_id);
      rows.push(item);
    }
    return rows;
  }, [lifecycle.data?.revisions, lifecycleOther.data?.revisions]);

  // Auto-select the newest draft/in-review revision so the report body
  // renders immediately without requiring an extra fetch or a manual click.
  // Prefer the revision from the current response language; the other-language
  // query is only a fallback so the panel never shows an empty list.
  useEffect(() => {
    const primaryRevisions = lifecycle.data?.revisions || [];
    const secondaryRevisions = lifecycleOther.data?.revisions || [];
    const pickBest = (rows: ReportLifecycleRevision[]) =>
      rows
        .filter((revision) => revision.status === "draft" || revision.status === "in_review" || revision.status === "final")
        .sort((a, b) => b.revision - a.revision)[0] || null;
    const primaryBest = pickBest(primaryRevisions);
    const secondaryBest = pickBest(secondaryRevisions);
    const best = primaryBest || secondaryBest;
    if (!best) return;
    const selectedIsPrimary = Boolean(selectedReportId && primaryRevisions.some((revision) => revision.report_id === selectedReportId));
    if (!selectedReportId) {
      setSelectedReportId(best.report_id);
      return;
    }
    // If the current selection is from the other language while a draft in the
    // current language exists, switch so the rendered report matches the UI.
    if (primaryBest && !selectedIsPrimary) {
      setSelectedReportId(primaryBest.report_id);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lifecycle.data?.revisions, lifecycleOther.data?.revisions, selectedReportId]);
  const busy = createDraft.isPending || generateReport.isPending || submit.isPending || finalize.isPending || reopen.isPending || removeRevision.isPending;
  const published = revisions.filter((revision) => revision.status === "final");
  const drafts = revisions.filter((revision) => revision.status === "draft" || revision.status === "in_review");
  const archived = revisions.filter((revision) => revision.status === "superseded" || revision.status === "deleted");

  return (
    <Panel title={L("report.lifecycle.title")} eyebrow={L("report.lifecycle.eyebrow")} span="span-6">
      <Space wrap className="button-row">
        <Tooltip title={L("report.lifecycle.liveReadyTitle")}>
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
        </Tooltip>
        {reportScope === "engagement" && engagementId ? (
          <Tooltip title={L("report.lifecycle.generateMatureTitle")}>
            <Button
              icon={<FileAddOutlined />}
              onClick={() => generateReport.mutate()}
              loading={generateReport.isPending}
              disabled={!scopeReady || busy}
            >
              {L("report.lifecycle.generateMature")}
            </Button>
          </Tooltip>
        ) : null}
        <Tooltip title={L("report.lifecycle.liveReadyDescription")}>
          <Button
            icon={<FileAddOutlined />}
            onClick={() => createDraft.mutate()}
            loading={createDraft.isPending}
            disabled={!scopeReady || !liveReport || busy}
          >
            {L("report.lifecycle.createDraft")}
          </Button>
        </Tooltip>
      </Space>
      {liveReport && !selectedReportId ? (
        <Alert
          type="info"
          showIcon
          className="report-lifecycle-live-hint"
          title={L("report.lifecycle.liveReadyTitle")}
          description={L("report.lifecycle.liveReadyDescription")}
        />
      ) : null}
      {error ? <Alert type="error" showIcon title={L("report.lifecycle.actionFailed")} description={error} /> : null}
      {lifecycle.isError ? (
        <Alert type="error" showIcon title={L("report.lifecycle.loadFailed")} description={(lifecycle.error as Error).message} />
      ) : null}
      {lifecycle.isLoading ? <Skeleton className="report-lifecycle-loading" active title={false} paragraph={{ rows: 2 }} /> : null}
      {!lifecycle.isLoading && !revisions.length ? <Empty>{L("report.lifecycle.empty")}</Empty> : null}
      {!lifecycle.isLoading && revisions.length ? (
        <>
          <div className="report-lifecycle-group">
            <h4 className="report-lifecycle-group-title">{L("report.lifecycle.published")}</h4>
            {published.length ? (
              <div className="report-lifecycle-list" role="list">
                {published.map((revision) => renderLifecycleRow(revision, L, selectedReportId, setSelectedReportId, reopen, busy))}
              </div>
            ) : (
              <Empty>{L("report.lifecycle.noPublished")}</Empty>
            )}
          </div>
          <div className="report-lifecycle-group">
            <h4 className="report-lifecycle-group-title">{L("report.lifecycle.drafts")}</h4>
            {drafts.length ? (
              <div className="report-lifecycle-list" role="list">
                {drafts.map((revision) =>
                  renderLifecycleRow(revision, L, selectedReportId, setSelectedReportId, reopen, busy, submit, finalize, removeRevision),
                )}
              </div>
            ) : (
              <Empty>{L("report.lifecycle.noDrafts")}</Empty>
            )}
          </div>
          {archived.length ? (
            <div className="report-lifecycle-group report-lifecycle-archived">
              <h4 className="report-lifecycle-group-title">{L("report.lifecycle.status.superseded")} / {L("report.lifecycle.status.deleted")}</h4>
              <div className="report-lifecycle-list" role="list">
                {archived.map((revision) =>
                  renderLifecycleRow(revision, L, selectedReportId, setSelectedReportId, reopen, busy, undefined, undefined, removeRevision, true),
                )}
              </div>
            </div>
          ) : null}
        </>
      ) : null}
    </Panel>
  );
}

function renderLifecycleRow(
  revision: ReportLifecycleRevision,
  L: (keyOrZh: string, params?: Record<string, string | number | boolean>) => string,
  selectedReportId: string,
  setSelectedReportId: (id: string) => void,
  reopen: any,
  busy: boolean,
  submit?: any,
  finalize?: any,
  removeRevision?: any,
  archivedOnly = false,
) {
  const selected = selectedReportId === revision.report_id;
  return (
    <div key={revision.report_id} role="listitem" className="report-lifecycle-item">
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
          <>
            <Button
              type="link"
              size="small"
              icon={<SendOutlined />}
              onClick={() => submit?.mutate(revision.report_id)}
              disabled={busy}
            >
              {L("report.lifecycle.submit")}
            </Button>
            <Popconfirm
              title={L("report.lifecycle.deleteConfirm")}
              onConfirm={() => removeRevision?.mutate(revision.report_id)}
            >
              <Button type="link" size="small" danger icon={<DeleteOutlined />} disabled={busy}>
                {L("report.lifecycle.delete")}
              </Button>
            </Popconfirm>
          </>
        ) : revision.status === "in_review" ? (
          <>
            <Popconfirm
              title={L("report.lifecycle.finalizeConfirm")}
              onConfirm={() => finalize?.mutate(revision.report_id)}
            >
              <Button type="link" size="small" icon={<CheckCircleOutlined />} disabled={busy}>
                {L("report.lifecycle.finalize")}
              </Button>
            </Popconfirm>
            <Popconfirm title={L("report.lifecycle.reopenConfirm")} onConfirm={() => reopen.mutate(revision.report_id)}>
              <Button type="link" size="small" icon={<UndoOutlined />} disabled={busy}>
                {L("report.lifecycle.reopen")}
              </Button>
            </Popconfirm>
          </>
        ) : revision.status === "final" ? (
          <Popconfirm title={L("report.lifecycle.reopenConfirm")} onConfirm={() => reopen.mutate(revision.report_id)}>
            <Button type="link" size="small" icon={<UndoOutlined />} disabled={busy}>
              {L("report.lifecycle.reopen")}
            </Button>
          </Popconfirm>
        ) : archivedOnly && revision.status === "superseded" ? (
          <Popconfirm
            title={L("report.lifecycle.deleteConfirm")}
            onConfirm={() => removeRevision?.mutate(revision.report_id)}
          >
            <Button type="link" size="small" danger icon={<DeleteOutlined />} disabled={busy}>
              {L("report.lifecycle.delete")}
            </Button>
          </Popconfirm>
        ) : null}
      </div>
    </div>
  );
}

function reportLifecycleTone(status: ReportLifecycleRevision["status"]): string {
  if (status === "final") return "ok";
  if (status === "in_review") return "warn";
  if (status === "superseded") return "neutral";
  if (status === "deleted") return "neutral";
  return "ready";
}
