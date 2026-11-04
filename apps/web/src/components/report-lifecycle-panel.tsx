import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, Button, Checkbox, Popconfirm, Skeleton, Space, Tooltip, Typography } from "antd";
import { CheckCircleOutlined, DeleteOutlined, FileAddOutlined, SendOutlined, UndoOutlined } from "@ant-design/icons";

import { api } from "../api";
import { useI18n } from "../i18n";
import { netsecQueryKeys } from "../product/query-keys";
import type { ReportLifecycleListResponse, ReportLifecycleRevision, ReportResponse } from "../types";
import { compact } from "../ui-format";
import { formatTimestamp } from "../product/time-format";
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
  const [selectedDraftIds, setSelectedDraftIds] = useState<string[]>([]);
  // A manual row/Live click must not be overridden by the auto-select effect
  // (which prefers the current UI language); reset only when scope/language changes.
  const [userPicked, setUserPicked] = useState(false);
  const [batchBusy, setBatchBusy] = useState(false);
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
        : api.missionReports(engagementId, missionId, conversationId, responseLanguage, reportKind)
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
        : api.missionReports(engagementId, missionId, conversationId, otherLanguage, reportKind)
    ) as Promise<ReportLifecycleListResponse>,
    enabled: scopeReady,
  });
  // The sibling document family (results <-> audit) is shown side by side so
  // an operator always sees e.g. "results=draft, audit=final" instead of only
  // the tab they happen to be on.
  const siblingKind: "results" | "audit" = reportKind === "results" ? "audit" : "results";
  const siblingLifecycleKey =
    reportScope === "engagement"
      ? netsecQueryKeys.engagement.reportLifecycle(engagementId, responseLanguage, siblingKind)
      : netsecQueryKeys.mission.reportLifecycle(missionId, conversationId, responseLanguage, siblingKind);
  const siblingLifecycle = useQuery({
    queryKey: siblingLifecycleKey,
    queryFn: () => (
      reportScope === "engagement"
        ? api.engagementReports(engagementId, responseLanguage, siblingKind)
        : api.missionReports(engagementId, missionId, conversationId, responseLanguage, siblingKind)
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
    // Report generation can take minutes because it writes both project and
    // per-mission reports.  Queue it and let the existing event/task polling
    // surface progress instead of holding the browser request open.
    mutationFn: () => api.enqueueReportWriter(engagementId, { actor_id: "operator" }) as Promise<{ status: string }>,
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

  const toggleDraftSelection = (reportId: string, checked: boolean) => {
    setSelectedDraftIds((current) =>
      checked ? [...current, reportId] : current.filter((id) => id !== reportId),
    );
  };

  const runBatch = async (kind: "submit" | "delete", ids: string[]) => {
    setBatchBusy(true);
    let ok = 0;
    let failed = 0;
    for (const reportId of ids) {
      try {
        if (kind === "submit") {
          await api.submitReport(reportId, { actor_id: "operator" });
        } else {
          await api.deleteReportRevision(reportId, { actor_id: "operator" });
        }
        ok += 1;
      } catch {
        failed += 1;
      }
    }
    setSelectedDraftIds([]);
    setError(L("report.lifecycle.batchResult", { ok, failed }));
    void invalidate();
    setBatchBusy(false);
  };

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

  // Open revisions are deduplicated per document family (language x kind) and
  // the current UI language wins.  The daemon's legacy en-US template family
  // can otherwise sit next to the mature Report Writer family and both look
  // "open" in the review panel.
  const openRevisions = useMemo(() => {
    const open = revisions
      .filter((revision) => revision.status === "draft" || revision.status === "in_review")
      .sort((a, b) => b.revision - a.revision);
    const byDocument = new Map<string, ReportLifecycleRevision>();
    for (const revision of open) {
      const current = byDocument.get(revision.document_id);
      if (!current || revision.revision > current.revision) byDocument.set(revision.document_id, revision);
    }
    const rows = [...byDocument.values()].sort((a, b) => {
      const aPrimary = a.response_language === responseLanguage ? 0 : 1;
      const bPrimary = b.response_language === responseLanguage ? 0 : 1;
      if (aPrimary !== bPrimary) return aPrimary - bPrimary;
      return b.revision - a.revision;
    });
    return rows;
  }, [revisions, responseLanguage]);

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
    if (userPicked) return;
    const primaryLoaded = Boolean(lifecycle.data);
    const primaryBest = pickBest(primaryRevisions);
    const secondaryBest = pickBest(secondaryRevisions);
    // While the primary (current UI language) query is still loading, do not
    // fall back to the other language; that would flash the wrong report and
    // fight the language switch. After load, an empty primary family may fall
    // back to the sibling language so the panel never looks empty.
    const best = primaryLoaded ? primaryBest || secondaryBest : primaryBest;
    if (!best) return;
    const selectedIsPrimary = Boolean(selectedReportId && primaryRevisions.some((revision) => revision.report_id === selectedReportId));
    if (!selectedReportId) {
      setSelectedReportId(best.report_id);
      return;
    }
    // If the current selection is from the other language while a draft in the
    // current language exists, switch so the rendered report matches the UI
    // (unless the operator explicitly picked a revision).
    if (primaryBest && !selectedIsPrimary) {
      setSelectedReportId(primaryBest.report_id);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lifecycle.data?.revisions, lifecycleOther.data?.revisions, selectedReportId]);
  useEffect(() => {
    setUserPicked(false);
    setSelectedReportId("");
    setSelectedDraftIds([]);
  }, [responseLanguage, reportScope, missionId, conversationId, engagementId]);
  const [showAllArchived, setShowAllArchived] = useState(false);
  const busy = createDraft.isPending || generateReport.isPending || submit.isPending || finalize.isPending || reopen.isPending || removeRevision.isPending;
  const published = revisions.filter((revision) => revision.status === "final");
  const drafts = openRevisions;
  const latestStatusFor = (
    list: ReportLifecycleListResponse | undefined,
  ): "final" | "in_review" | "draft" | "none" => {
    const rows = list?.revisions || [];
    for (const status of ["final", "in_review", "draft"] as const) {
      if (rows.some((revision) => revision.status === status)) return status;
    }
    return "none";
  };
  const resultsStatus = latestStatusFor(reportKind === "results" ? lifecycle.data : siblingLifecycle.data);
  const auditStatus = latestStatusFor(reportKind === "audit" ? lifecycle.data : siblingLifecycle.data);
  // Superseded revisions are actionable (can be cleaned up); deleted revisions
  // are already cleaned and kept only for audit, so they are hidden from the
  // review panel to avoid a long list of "已删除" rows.
  const archived = revisions.filter((revision) => revision.status === "superseded");
  const visibleArchived = showAllArchived ? archived : archived.slice(0, 15);

  return (
    <Panel title={L("report.lifecycle.title")} eyebrow={L("report.lifecycle.eyebrow")} span="span-6">
      <Space wrap className="button-row">
        <Tooltip title={L("report.lifecycle.liveReadyTitle")}>
          <Button
            type={!selectedReportId ? "primary" : "default"}
            onClick={() => {
              setUserPicked(true);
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
      <div className="report-lifecycle-sibling" role="status">
        <span>
          {L("report.lifecycle.results")}:
          <Badge tone={reportLifecycleTone(resultsStatus)}>
            {L(resultsStatus === "none" ? "report.lifecycle.none" : `report.lifecycle.status.${resultsStatus}`)}
          </Badge>
        </span>
        <span>
          {L("report.lifecycle.audit")}:
          <Badge tone={reportLifecycleTone(auditStatus)}>
            {L(auditStatus === "none" ? "report.lifecycle.none" : `report.lifecycle.status.${auditStatus}`)}
          </Badge>
        </span>
      </div>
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
                {published.map((revision) => renderLifecycleRow(revision, L, selectedReportId, setSelectedReportId, () => setUserPicked(true), reopen, busy))}
              </div>
            ) : (
              <Empty>{L("report.lifecycle.noPublished")}</Empty>
            )}
          </div>
          <div className="report-lifecycle-group">
            <h4 className="report-lifecycle-group-title">{L("report.lifecycle.drafts")}</h4>
            {drafts.length ? (
              <>
                <Space wrap style={{ marginBottom: 8 }}>
                  <Checkbox
                    indeterminate={selectedDraftIds.length > 0 && selectedDraftIds.length < drafts.length}
                    checked={selectedDraftIds.length === drafts.length}
                    onChange={(event) =>
                      setSelectedDraftIds(event.target.checked ? drafts.map((revision) => revision.report_id) : [])
                    }
                  >
                    {L("report.lifecycle.selectAllDrafts")}
                  </Checkbox>
                  <Button
                    size="small"
                    type="primary"
                    icon={<SendOutlined />}
                    disabled={!selectedDraftIds.length || batchBusy}
                    loading={batchBusy}
                    onClick={() => void runBatch("submit", selectedDraftIds)}
                  >
                    {L("report.lifecycle.batchSubmit", { count: selectedDraftIds.length })}
                  </Button>
                  <Popconfirm
                    title={L("report.lifecycle.batchDeleteConfirm")}
                    onConfirm={() => void runBatch("delete", selectedDraftIds)}
                  >
                    <Button size="small" danger icon={<DeleteOutlined />} disabled={!selectedDraftIds.length || batchBusy}>
                      {L("report.lifecycle.batchDelete", { count: selectedDraftIds.length })}
                    </Button>
                  </Popconfirm>
                </Space>
                <div className="report-lifecycle-list" role="list">
                  {drafts.map((revision) => (
                    <div key={revision.report_id} className="report-lifecycle-item-with-select">
                      <Checkbox
                        checked={selectedDraftIds.includes(revision.report_id)}
                        onChange={(event) => toggleDraftSelection(revision.report_id, event.target.checked)}
                      />
                      {renderLifecycleRow(revision, L, selectedReportId, setSelectedReportId, () => setUserPicked(true), reopen, busy, submit, finalize, removeRevision)}
                    </div>
                  ))}
                </div>
              </>
            ) : (
              <Empty>{L("report.lifecycle.noDrafts")}</Empty>
            )}
          </div>
          {archived.length ? (
            <div className="report-lifecycle-group report-lifecycle-archived">
              <h4 className="report-lifecycle-group-title">
                {L("report.lifecycle.status.superseded")} / {L("report.lifecycle.status.deleted")}
                <span className="report-lifecycle-archived-count"> ({archived.length})</span>
              </h4>
              <div className="report-lifecycle-list" role="list">
                {visibleArchived.map((revision) =>
                  renderLifecycleRow(revision, L, selectedReportId, setSelectedReportId, () => setUserPicked(true), reopen, busy, undefined, undefined, removeRevision, true),
                )}
              </div>
              <Space wrap style={{ marginTop: 6 }}>
                {archived.length > 15 ? (
                  <Button type="link" size="small" onClick={() => setShowAllArchived((current) => !current)}>
                    {showAllArchived
                      ? L("report.lifecycle.collapseArchived")
                      : L("report.lifecycle.showAllArchived", { count: archived.length })}
                  </Button>
                ) : null}
                <Popconfirm
                  title={L("report.lifecycle.cleanupArchivedConfirm", { count: archived.length })}
                  onConfirm={() => void runBatch("delete", archived.map((revision) => revision.report_id))}
                >
                  <Button size="small" danger disabled={batchBusy} loading={batchBusy}>
                    {L("report.lifecycle.cleanupArchived", { count: archived.length })}
                  </Button>
                </Popconfirm>
              </Space>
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
  markUserPicked: () => void,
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
        onClick={() => {
          markUserPicked();
          setSelectedReportId(revision.report_id);
        }}
      >
        <span>
          <Typography.Text strong>{L("report.lifecycle.revision", { revision: revision.revision })}</Typography.Text>
          <Typography.Text type="secondary">{formatTimestamp(revision.created_at)}</Typography.Text>
          <Badge tone="neutral">{revision.response_language}</Badge>
          {revision.review_notes?.includes("Report Writer Agent") ? <Badge tone="ok">{L("report.lifecycle.mature")}</Badge> : null}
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

function reportLifecycleTone(status: ReportLifecycleRevision["status"] | "none"): string {
  if (status === "final") return "ok";
  if (status === "in_review") return "warn";
  if (status === "superseded") return "neutral";
  if (status === "deleted") return "neutral";
  return "ready";
}
