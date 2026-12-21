import {
  CloudDownloadOutlined,
  CloudUploadOutlined,
  ClearOutlined,
  DeleteOutlined,
  FileSearchOutlined,
  FileAddOutlined,
  GlobalOutlined,
  ImportOutlined,
  MoreOutlined,
  PauseCircleOutlined,
  PlayCircleOutlined,
  ReloadOutlined,
  StopOutlined,
  SyncOutlined,
  UndoOutlined,
} from "@ant-design/icons";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Alert,
  App,
  Button,
  Descriptions,
  Drawer,
  Dropdown,
  Empty,
  Form,
  Input,
  Modal,
  Popconfirm,
  Space,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Upload,
} from "antd";
import type { UploadProps } from "antd";
import { useEffect, useMemo, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { netsecQueryKeys } from "../../product/query-keys";
import { usePaging } from "../../product/table-paging";
import { formatTimestamp } from "../../product/time-format";
import type {
  KnowledgeDocumentDetailResponse,
  KnowledgeDocumentListResponse,
  KnowledgeDocumentMutationResponse,
  KnowledgeDocumentPurgeResponse,
  KnowledgeDocumentRefreshResponse,
  KnowledgeDocumentPreviewResponse,
  KnowledgeDocumentRecord,
  KnowledgeDocumentVersionRecord,
  KnowledgeDocumentVersionCleanupResponse,
  KnowledgeCatalogOrphanRecord,
  KnowledgeCatalogReconciliationResponse,
  KnowledgeIngestionJobRecord,
  KnowledgeObjectGarbageCollectionPreview,
  KnowledgeObjectGarbageCollectionResponse,
} from "../../types";
import {
  knowledgeMetadataValue,
  knowledgeReplicationLaneLabel,
  knowledgeReplicationStatusLabel,
  knowledgeValueLabel,
} from "./knowledge-labels";

type UrlForm = {
  url: string;
  title?: string;
  tags?: string;
};

type MarkdownForm = {
  title: string;
  body: string;
  tags?: string;
};

type PurgeTarget = {
  kind: "document" | "orphan";
  id: string;
  title: string;
};

export function KnowledgeDocumentWorkspace() {
  // Both reconciliation tables are short lists: they page, and they do not offer a size
  // chooser they cannot honour.
  const orphanPaging = usePaging(6, undefined, { showSizeChanger: false });
  const gcPaging = usePaging(8, undefined, { showSizeChanger: false });
  const DOCUMENT_PAGE_SIZE = 50;
  const { t } = useI18n();
  const { message, modal } = App.useApp();
  const queryClient = useQueryClient();
  const [selectedDocumentId, setSelectedDocumentId] = useState("");
  const [selectedVersion, setSelectedVersion] = useState<number | undefined>();
  const [urlModalOpen, setUrlModalOpen] = useState(false);
  const [markdownModalOpen, setMarkdownModalOpen] = useState(false);
  const [purgeTarget, setPurgeTarget] = useState<PurgeTarget | null>(null);
  const [purgeConfirmation, setPurgeConfirmation] = useState("");
  const [gcDrawerOpen, setGcDrawerOpen] = useState(false);
  const [gcSelectedUris, setGcSelectedUris] = useState<string[]>([]);
  const [gcConfirmation, setGcConfirmation] = useState("");
  const [gcReason, setGcReason] = useState("");
  const [documentPage, setDocumentPage] = useState(1);
  const [documentPageSize, setDocumentPageSize] = useState(10);
  const [urlForm] = Form.useForm<UrlForm>();
  const [markdownForm] = Form.useForm<MarkdownForm>();
  const observedDocumentStatesRef = useRef<Map<string, KnowledgeDocumentVersionRecord["status"]>>(new Map());
  const documentPagination = useMemo(
    () => ({
      current: documentPage,
      pageSize: documentPageSize,
      showSizeChanger: true,
      pageSizeOptions: [10, 20, 50, 100],
      showTotal: (total: number) => t("knowledge.documents.totalCount", { count: total }),
      onChange: (page: number) => setDocumentPage(page),
      onShowSizeChange: (_: number, size: number) => {
        setDocumentPageSize(size);
        setDocumentPage(1);
      },
    }),
    [documentPage, documentPageSize, t],
  );

  const documentsQuery = useInfiniteQuery({
    queryKey: [...netsecQueryKeys.global.knowledgeDocuments, "paged"],
    queryFn: ({ pageParam }) =>
      api.knowledgeDocuments({
        limit: DOCUMENT_PAGE_SIZE,
        offset: pageParam,
      }) as Promise<KnowledgeDocumentListResponse>,
    initialPageParam: 0,
    getNextPageParam: (lastPage, allPages) =>
      lastPage.documents.length === DOCUMENT_PAGE_SIZE
        ? allPages.length * DOCUMENT_PAGE_SIZE
        : undefined,
    refetchInterval: (query) =>
      query.state.data?.pages.some((page) =>
        page.documents.some((document) => isProcessingDocumentStatus(document.latest.status)),
      )
        ? 2500
        : false,
  });
  const allDocuments = useMemo(() => {
    const pages = documentsQuery.data?.pages || [];
    const seen = new Set<string>();
    return pages.flatMap((page) => page.documents).filter((document) => {
      if (seen.has(document.document_id)) return false;
      seen.add(document.document_id);
      return true;
    });
  }, [documentsQuery.data?.pages]);
  const detailQuery = useQuery({
    queryKey: netsecQueryKeys.global.knowledgeDocument(selectedDocumentId),
    queryFn: () => api.knowledgeDocument(selectedDocumentId) as Promise<KnowledgeDocumentDetailResponse>,
    enabled: Boolean(selectedDocumentId),
    refetchInterval: (query) =>
      query.state.data?.jobs.some((job) => job.status === "queued" || job.status === "running")
        ? 2000
        : false,
  });
  const reconciliationQuery = useQuery({
    queryKey: netsecQueryKeys.global.knowledgeReconciliation,
    queryFn: () => api.knowledgeReconciliation() as Promise<KnowledgeCatalogReconciliationResponse>,
  });
  const objectGcPreviewQuery = useQuery({
    queryKey: netsecQueryKeys.global.knowledgeObjectGcPreview(86400),
    queryFn: () => api.knowledgeObjectGcPreview(86400) as Promise<KnowledgeObjectGarbageCollectionPreview>,
    enabled: gcDrawerOpen,
  });
  const previewVersion = selectedVersion || detailQuery.data?.document.latest_version;
  const previewVersionRecord = detailQuery.data?.versions.find((version) => version.version === previewVersion);
  const previewQuery = useQuery({
    queryKey: [
      ...netsecQueryKeys.global.knowledgeDocument(selectedDocumentId),
      "preview",
      previewVersion || 0,
    ],
    queryFn: () =>
      api.previewKnowledgeDocument(
        selectedDocumentId,
        previewVersion,
      ) as Promise<KnowledgeDocumentPreviewResponse>,
    enabled: Boolean(
      selectedDocumentId
      && detailQuery.data
      && previewVersionRecord?.extracted_markdown_uri,
    ),
  });

  const refreshKnowledge = async (documentId?: string) => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.knowledgeDocuments }),
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.knowledgeCatalog }),
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.knowledgeIndexRuns }),
      queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.knowledgeReconciliation }),
      queryClient.invalidateQueries({ queryKey: ["netsec", "global", "knowledge", "graph"] }),
      documentId
        ? queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.knowledgeDocument(documentId) })
        : Promise.resolve(),
    ]);
  };

  const cacheDocument = (document: KnowledgeDocumentRecord) => {
    queryClient.setQueryData<KnowledgeDocumentListResponse>(
      netsecQueryKeys.global.knowledgeDocuments,
      (current) => ({
        documents: [
          document,
          ...(current?.documents || []).filter((item) => item.document_id !== document.document_id),
        ].sort((left, right) => right.updated_at.localeCompare(left.updated_at)),
      }),
    );
    queryClient.setQueryData<KnowledgeDocumentDetailResponse>(
      netsecQueryKeys.global.knowledgeDocument(document.document_id),
      (current) => current ? { ...current, document } : current,
    );
  };

  const cacheDocumentMutation = (result: KnowledgeDocumentMutationResponse) => {
    cacheDocument(result.document);
    queryClient.setQueryData<KnowledgeDocumentDetailResponse>(
      netsecQueryKeys.global.knowledgeDocument(result.document.document_id),
      (current) => current
        ? {
            ...current,
            document: result.document,
            versions: [
              result.version,
              ...current.versions.filter((item) => item.version !== result.version.version),
            ].sort((left, right) => right.version - left.version),
          }
        : current,
    );
  };

  const refreshKnowledgeInBackground = (documentId?: string) => {
    void refreshKnowledge(documentId);
  };

  useEffect(() => {
    const documents = documentsQuery.data?.pages?.flatMap((page) => page.documents);
    if (!documents) return;
    const previousStates = observedDocumentStatesRef.current;
    const nextStates = new Map<string, KnowledgeDocumentVersionRecord["status"]>();
    const completedDocuments: KnowledgeDocumentRecord[] = [];
    for (const document of documents) {
      const status = document.latest.status;
      nextStates.set(document.document_id, status);
      const previousStatus = previousStates.get(document.document_id);
      if (previousStatus && isProcessingDocumentStatus(previousStatus) && !isProcessingDocumentStatus(status)) {
        completedDocuments.push(document);
      }
    }
    observedDocumentStatesRef.current = nextStates;
    if (!completedDocuments.length) return;

    refreshKnowledgeInBackground();
    const failed = completedDocuments.filter((document) => document.latest.status === "failed");
    if (failed.length) {
      void message.error(t("knowledge.documents.ingestFailed"));
    } else {
      void message.success(t("knowledge.documents.uploaded"));
    }
  }, [documentsQuery.data?.pages, message, queryClient, t]);

  const uploadMutation = useMutation({
    mutationFn: (formData: FormData) => api.uploadKnowledgeDocument(formData) as Promise<KnowledgeDocumentMutationResponse>,
    onSuccess: (result) => {
      cacheDocumentMutation(result);
      setSelectedDocumentId(result.document.document_id);
      setSelectedVersion(result.version.version);
      refreshKnowledgeInBackground(result.document.document_id);
      void message.success(
        result.version.status === "failed"
          ? t("knowledge.documents.ingestFailed")
          : isProcessingDocumentStatus(result.version.status)
            ? t("knowledge.documents.ingestQueued")
            : t("knowledge.documents.uploaded"),
      );
    },
    onError: (error) => void message.error(userFacingErrorMessage(error, t, t("knowledge.documents.uploadFailed"))),
  });
  const urlMutation = useMutation({
    mutationFn: (values: UrlForm) =>
      api.ingestKnowledgeUrl({
        actor_id: "operator",
        url: values.url,
        title: values.title || null,
        tags: splitTags(values.tags),
      }) as Promise<KnowledgeDocumentMutationResponse>,
    onSuccess: (result) => {
      setUrlModalOpen(false);
      urlForm.resetFields();
      cacheDocumentMutation(result);
      setSelectedDocumentId(result.document.document_id);
      setSelectedVersion(result.version.version);
      refreshKnowledgeInBackground(result.document.document_id);
      void message.success(
        isProcessingDocumentStatus(result.version.status)
          ? t("knowledge.documents.ingestQueued")
          : t("knowledge.documents.urlImported"),
      );
    },
    onError: (error) => void message.error(userFacingErrorMessage(error, t, t("knowledge.documents.urlImportFailed"))),
  });
  const statusMutation = useMutation({
    mutationFn: ({ documentId, status }: { documentId: string; status: "active" | "disabled" }) =>
      api.updateKnowledgeDocumentStatus(documentId, {
        actor_id: "operator",
        status,
        reason: "Operator updated document availability from the Knowledge workspace.",
      }) as Promise<KnowledgeDocumentRecord>,
    onSuccess: (document) => {
      cacheDocument(document);
      refreshKnowledgeInBackground(document.document_id);
      void message.success(t(statusLabelKey(document.status)));
    },
    onError: (error) => void message.error(userFacingErrorMessage(error, t, t("knowledge.documents.statusFailed"))),
  });
  const rollbackMutation = useMutation({
    mutationFn: ({ documentId, version }: { documentId: string; version: number }) =>
      api.rollbackKnowledgeDocument(documentId, {
        actor_id: "operator",
        version,
        reason: "Operator restored a reviewed Knowledge document version.",
      }) as Promise<KnowledgeDocumentMutationResponse>,
    onSuccess: (result) => {
      cacheDocumentMutation(result);
      setSelectedVersion(result.version.version);
      refreshKnowledgeInBackground(result.document.document_id);
      void message.success(t("knowledge.documents.rollbackPublished"));
    },
    onError: (error) => void message.error(userFacingErrorMessage(error, t, t("knowledge.documents.rollbackFailed"))),
  });
  const retryMutation = useMutation({
    mutationFn: ({ documentId, version }: { documentId: string; version: number }) =>
      api.retryKnowledgeDocument(documentId, version) as Promise<KnowledgeDocumentMutationResponse>,
    onSuccess: (result) => {
      cacheDocumentMutation(result);
      setSelectedVersion(result.version.version);
      refreshKnowledgeInBackground(result.document.document_id);
      if (result.version.status === "failed" || result.version.status === "degraded") {
        void message.error(
          result.version.error_message
          || result.job.error_message
          || t("knowledge.documents.retryFailed"),
        );
      } else if (isProcessingDocumentStatus(result.version.status)) {
        void message.info(t("knowledge.documents.ingestQueued"));
      } else {
        void message.success(t("knowledge.documents.retryCompleted"));
      }
    },
    onError: (error) => void message.error(userFacingErrorMessage(error, t, t("knowledge.documents.retryFailed"))),
  });
  const reprocessMutation = useMutation({
    mutationFn: (documentId: string) =>
      api.reprocessKnowledgeDocument(documentId, {
        actor_id: "operator",
        reason: "Operator requested a complete rebuild from the retained raw source.",
      }) as Promise<KnowledgeDocumentMutationResponse>,
    onSuccess: (result) => {
      cacheDocumentMutation(result);
      setSelectedVersion(result.version.version);
      refreshKnowledgeInBackground(result.document.document_id);
      if (result.version.status === "failed" || result.version.status === "degraded") {
        void message.error(
          result.version.error_message
          || result.job.error_message
          || t("knowledge.documents.reprocessFailed"),
        );
      } else if (isProcessingDocumentStatus(result.version.status)) {
        void message.info(t("knowledge.documents.reprocessQueued"));
      } else {
        void message.success(t(
          result.document.status === "disabled"
            ? "knowledge.documents.reprocessCompletedDisabled"
            : "knowledge.documents.reprocessCompleted",
        ));
      }
    },
    onError: (error) => void message.error(userFacingErrorMessage(error, t, t("knowledge.documents.reprocessFailed"))),
  });
  const cleanupFailedMutation = useMutation({
    mutationFn: ({ documentId, version }: { documentId: string; version: number }) =>
      api.cleanupKnowledgeDocumentVersion(documentId, version) as Promise<KnowledgeDocumentVersionCleanupResponse>,
    onSuccess: (result) => {
      cacheDocument(result.document);
      queryClient.setQueryData<KnowledgeDocumentDetailResponse>(
        netsecQueryKeys.global.knowledgeDocument(result.document.document_id),
        (current) => current
          ? {
              ...current,
              document: result.document,
              versions: current.versions.filter((item) => item.version !== result.removed_version),
            }
          : current,
      );
      setSelectedVersion(result.document.latest_version);
      refreshKnowledgeInBackground(result.document.document_id);
      void message.success(t("knowledge.documents.cleanFailedCompleted"));
    },
    onError: (error) => void message.error(userFacingErrorMessage(error, t, t("knowledge.documents.cleanFailedFailed"))),
  });
  const adoptMutation = useMutation({
    mutationFn: (sourceId: string) =>
      api.adoptKnowledgeCatalogSource(sourceId, {
        actor_id: "operator",
        reason: "Operator adopted an unmanaged runtime Knowledge source.",
      }) as Promise<KnowledgeDocumentMutationResponse>,
    onSuccess: (result) => {
      cacheDocumentMutation(result);
      setSelectedDocumentId(result.document.document_id);
      setSelectedVersion(result.version.version);
      refreshKnowledgeInBackground(result.document.document_id);
      void reconciliationQuery.refetch();
      void message.success(t("knowledge.documents.adoptCompleted"));
    },
    onError: (error) => void message.error(userFacingErrorMessage(error, t, t("knowledge.documents.adoptFailed"))),
  });
  const purgeMutation = useMutation({
    mutationFn: (target: PurgeTarget) =>
      (target.kind === "document"
        ? api.purgeKnowledgeDocument(target.id, {
            actor_id: "operator",
            confirmation: purgeConfirmation.trim(),
          })
        : api.purgeKnowledgeCatalogSource(target.id, {
            actor_id: "operator",
            confirmation: purgeConfirmation.trim(),
            reason: `Operator confirmed purge of unmanaged source ${target.id}.`,
          })) as Promise<KnowledgeDocumentPurgeResponse>,
    onSuccess: (result) => {
      setPurgeTarget(null);
      setPurgeConfirmation("");
      if (selectedDocumentId === result.document_id) {
        setSelectedDocumentId("");
        setSelectedVersion(undefined);
      }
      queryClient.setQueryData<KnowledgeDocumentListResponse>(
        netsecQueryKeys.global.knowledgeDocuments,
        (current) => ({ documents: (current?.documents || []).filter((item) => item.document_id !== result.document_id) }),
      );
      queryClient.removeQueries({ queryKey: netsecQueryKeys.global.knowledgeDocument(result.document_id) });
      refreshKnowledgeInBackground();
      void reconciliationQuery.refetch();
      void message[result.replica_cleanup_pending ? "warning" : "success"](
        t(result.replica_cleanup_pending ? "knowledge.documents.purgeReplicaPending" : "knowledge.documents.purgeCompleted"),
      );
    },
    onError: (error) => void message.error(userFacingErrorMessage(error, t, t("knowledge.documents.purgeFailed"))),
  });
  const refreshNowMutation = useMutation({
    mutationFn: (documentId: string) =>
      api.refreshKnowledgeDocument(documentId) as Promise<KnowledgeDocumentRefreshResponse>,
    onSuccess: (result) => {
      cacheDocument(result.document);
      refreshKnowledgeInBackground(result.document.document_id);
      void message.success(
        result.outcome === "not_modified"
          ? t("knowledge.documents.refreshNotModified")
          : t("knowledge.documents.refreshUpdated"),
      );
    },
    onError: (error) => void message.error(userFacingErrorMessage(error, t, t("knowledge.documents.refreshFailed"))),
  });
  const refreshControlMutation = useMutation({
    mutationFn: ({ documentId, paused }: { documentId: string; paused: boolean }) =>
      api.controlKnowledgeDocumentRefresh(documentId, {
        actor_id: "operator",
        paused,
        reason: paused ? "Operator paused automatic URL refresh." : "Operator resumed automatic URL refresh.",
      }) as Promise<KnowledgeDocumentRecord>,
    onSuccess: (document) => {
      cacheDocument(document);
      refreshKnowledgeInBackground(document.document_id);
      void message.success(
        document.metadata.refresh_paused
          ? t("knowledge.documents.refreshPaused")
          : t("knowledge.documents.refreshResumed"),
      );
    },
    onError: (error) => void message.error(userFacingErrorMessage(error, t, t("knowledge.documents.refreshControlFailed"))),
  });
  const objectGcMutation = useMutation({
    mutationFn: () => api.collectKnowledgeObjectGarbage({
      actor_id: "operator",
      confirmation: gcConfirmation.trim(),
      reason: gcReason.trim(),
      minimum_age_seconds: 86400,
      object_uris: gcSelectedUris,
    }) as Promise<KnowledgeObjectGarbageCollectionResponse>,
    onSuccess: async (result) => {
      setGcSelectedUris([]);
      setGcConfirmation("");
      setGcReason("");
      await objectGcPreviewQuery.refetch();
      void message.success(t("knowledge.documents.gcCompleted", {
        count: result.deleted_object_uris.length,
        bytes: formatBytes(result.deleted_bytes),
      }));
    },
    onError: (error) => void message.error(userFacingErrorMessage(error, t, t("knowledge.documents.gcFailed"))),
  });

  const uploadRequest: NonNullable<UploadProps["customRequest"]> = async ({ file, onError, onSuccess }) => {
    try {
      const form = new FormData();
      form.append("file", file as Blob);
      form.append("actor_id", "operator");
      const result = await uploadMutation.mutateAsync(form);
      onSuccess?.(result);
    } catch (error) {
      onError?.(error instanceof Error ? error : new Error(String(error)));
    }
  };

  const columns = useMemo(
    () => [
      {
        title: t("knowledge.documents.document"),
        dataIndex: "title",
        key: "title",
        render: (_: unknown, document: KnowledgeDocumentRecord) => (
          <button
            type="button"
            className="knowledge-document-link"
            onClick={() => {
              setSelectedDocumentId(document.document_id);
              setSelectedVersion(document.latest_version);
            }}
          >
            <strong>{document.title}</strong>
            <span>{document.latest.original_filename}</span>
          </button>
        ),
      },
      {
        title: t("knowledge.documents.status"),
        dataIndex: "status",
        key: "status",
        width: 136,
        render: (status: KnowledgeDocumentRecord["status"]) => (
          <Tag color={statusColor(status)}>{t(statusLabelKey(status))}</Tag>
        ),
      },
      {
        title: t("knowledge.documents.version"),
        dataIndex: "latest_version",
        key: "version",
        width: 100,
        render: (version: number, document: KnowledgeDocumentRecord) => `v${version}${document.active_version ? ` / v${document.active_version}` : ""}`,
      },
      {
        title: t("knowledge.documents.chunks"),
        key: "chunks",
        width: 100,
        render: (_: unknown, document: KnowledgeDocumentRecord) => document.latest.chunk_count,
      },
      {
        title: t("knowledge.documents.updatedAt"),
        dataIndex: "updated_at",
        key: "updatedAt",
        width: 180,
        responsive: ["lg" as const],
        render: (value: string) => formatTimestamp(value),
      },
      {
        title: t("knowledge.documents.actions"),
        key: "actions",
        width: 112,
        fixed: "right" as const,
        render: (_: unknown, document: KnowledgeDocumentRecord) => (
          <Space size={4}>
            <Tooltip title={t("knowledge.documents.viewDetails")}>
              <Button
                type="text"
                icon={<FileSearchOutlined />}
                onClick={() => {
                  setSelectedDocumentId(document.document_id);
                  setSelectedVersion(document.latest_version);
                }}
              />
            </Tooltip>
            <Dropdown
              trigger={["click"]}
              menu={{
                items: [
                  ...(document.source_type === "web"
                    ? [
                        { key: "refresh", icon: <SyncOutlined />, label: t("knowledge.documents.refreshNow") },
                        {
                          key: "refresh-control",
                          icon: document.metadata.refresh_paused ? <PlayCircleOutlined /> : <PauseCircleOutlined />,
                          label: document.metadata.refresh_paused
                            ? t("knowledge.documents.resumeRefresh")
                            : t("knowledge.documents.pauseRefresh"),
                        },
                      ]
                    : []),
                  {
                    key: "status",
                    icon: document.status === "disabled" ? <ReloadOutlined /> : <StopOutlined />,
                    label: document.status === "disabled" ? t("knowledge.documents.enable") : t("knowledge.documents.disable"),
                  },
                  { key: "reprocess", icon: <ReloadOutlined />, label: t("knowledge.documents.reprocess") },
                  { type: "divider" as const },
                  { key: "purge", icon: <DeleteOutlined />, danger: true, label: t("knowledge.documents.purge") },
                ],
                onClick: ({ key }) => {
                  if (key === "refresh") refreshNowMutation.mutate(document.document_id);
                  if (key === "refresh-control") {
                    refreshControlMutation.mutate({
                      documentId: document.document_id,
                      paused: !Boolean(document.metadata.refresh_paused),
                    });
                  }
                  if (key === "status") {
                    statusMutation.mutate({
                      documentId: document.document_id,
                      status: document.status === "disabled" ? "active" : "disabled",
                    });
                  }
                  if (key === "reprocess") {
                    modal.confirm({
                      title: t("knowledge.documents.reprocess"),
                      content: t("knowledge.documents.reprocessConfirm"),
                      okText: t("common.confirm"),
                      cancelText: t("common.cancel"),
                      onOk: () => reprocessMutation.mutateAsync(document.document_id),
                    });
                  }
                  if (key === "purge") {
                    setPurgeTarget({ kind: "document", id: document.document_id, title: document.title });
                    setPurgeConfirmation("");
                  }
                },
              }}
            >
              <Button
                type="text"
                icon={<MoreOutlined />}
                loading={
                  refreshNowMutation.isPending
                  || refreshControlMutation.isPending
                  || statusMutation.isPending
                  || reprocessMutation.isPending
                }
              />
            </Dropdown>
          </Space>
        ),
      },
    ],
    [modal, refreshControlMutation, refreshNowMutation, reprocessMutation, statusMutation, t],
  );

  const detail = detailQuery.data;
  const drawerTabs = detail
    ? [
        {
          key: "preview",
          label: t("knowledge.documents.parsedPreview"),
          children: previewQuery.isLoading ? (
            <div className="knowledge-preview-loading">{t("common.loading")}</div>
          ) : previewQuery.data ? (
            <div className="markdown-reading knowledge-document-markdown">
              <ReactMarkdown remarkPlugins={[remarkGfm]}>{previewQuery.data.markdown}</ReactMarkdown>
            </div>
          ) : (
            <Empty description={t("knowledge.documents.noPreview")} />
          ),
        },
        {
          key: "versions",
          label: t("knowledge.documents.versionHistory"),
          children: (
            <VersionTable
              versions={detail.versions}
              activeVersion={detail.document.active_version}
              t={t}
              onPreview={(version) => setSelectedVersion(version)}
              onRollback={(version) => rollbackMutation.mutate({ documentId: detail.document.document_id, version })}
              onRetry={(version) => retryMutation.mutate({ documentId: detail.document.document_id, version })}
              onCleanup={(version) => cleanupFailedMutation.mutate({ documentId: detail.document.document_id, version })}
              busy={rollbackMutation.isPending || retryMutation.isPending || cleanupFailedMutation.isPending}
            />
          ),
        },
        {
          key: "metadata",
          label: t("knowledge.documents.metadata"),
          children: <DocumentMetadata document={detail.document} version={selectedVersionRecord(detail, selectedVersion)} t={t} />,
        },
        {
          key: "jobs",
          label: t("knowledge.documents.ingestionJobs"),
          children: <IngestionJobTable jobs={detail.jobs} t={t} />,
        },
      ]
    : [];

  return (
    <section className="panel span-12 knowledge-document-workspace">
      <div className="product-toolbar knowledge-document-toolbar">
        <div>
          <p className="eyebrow">{t("knowledge.eyebrow")}</p>
          <h2>{t("knowledge.documents.title")}</h2>
          <p className="muted">{t("knowledge.documents.subtitle")}</p>
        </div>
        <Space wrap>
          <Button icon={<FileAddOutlined />} onClick={() => setMarkdownModalOpen(true)}>
            {t("knowledge.documents.createMarkdown")}
          </Button>
          <Button icon={<GlobalOutlined />} onClick={() => setUrlModalOpen(true)}>
            {t("knowledge.documents.importUrl")}
          </Button>
          <Button
            icon={<ClearOutlined />}
            onClick={() => {
              setGcDrawerOpen(true);
              setGcSelectedUris([]);
              setGcConfirmation("");
              setGcReason("");
            }}
          >
            {t("knowledge.documents.storageCleanup")}
          </Button>
          <Button
            icon={<ReloadOutlined />}
            onClick={() => void Promise.all([documentsQuery.refetch(), reconciliationQuery.refetch()])}
            loading={documentsQuery.isFetching || reconciliationQuery.isFetching}
          >
            {t("common.refresh")}
          </Button>
        </Space>
      </div>

      <Upload.Dragger
        className="knowledge-document-dragger"
        accept=".pdf,.doc,.docx,.md,.markdown,.txt,.html,.htm,.json,.yaml,.yml"
        multiple={false}
        showUploadList={false}
        customRequest={uploadRequest}
        disabled={uploadMutation.isPending}
      >
        <p className="ant-upload-drag-icon"><CloudUploadOutlined /></p>
        <p className="ant-upload-text">{t("knowledge.documents.dropTitle")}</p>
        <p className="ant-upload-hint">{t("knowledge.documents.dropHint")}</p>
      </Upload.Dragger>

      {reconciliationQuery.isError ? (
        <Alert
          type="error"
          showIcon
          title={t("knowledge.documents.reconciliationFailed")}
          description={userFacingErrorMessage(reconciliationQuery.error, t)}
        />
      ) : null}
      {reconciliationQuery.data?.orphan_sources.length ? (
        <section className="knowledge-reconciliation-panel">
          <Alert
            type="warning"
            showIcon
            title={t("knowledge.documents.orphansTitle")}
            description={t("knowledge.documents.orphansDescription")}
          />
          <Table<KnowledgeCatalogOrphanRecord>
            rowKey="source_id"
            size="small"
            pagination={orphanPaging.pagination}
            dataSource={reconciliationQuery.data.orphan_sources}
            scroll={{ x: 720 }}
            columns={[
              {
                title: t("knowledge.documents.document"),
                key: "source",
                render: (_: unknown, source: KnowledgeCatalogOrphanRecord) => (
                  <div className="knowledge-document-link knowledge-document-link-static">
                    <strong>{source.title}</strong>
                    <span>{source.source_id}</span>
                  </div>
                ),
              },
              {
                title: t("knowledge.documents.status"),
                dataIndex: "status",
                width: 120,
                render: (value: string) => <Tag>{t(`status.${value}`)}</Tag>,
              },
              {
                title: t("knowledge.documents.orphanMode"),
                dataIndex: "conversion_mode",
                width: 190,
                render: (value: KnowledgeCatalogOrphanRecord["conversion_mode"]) => (
                  <Tag color={value === "raw_object" ? "green" : "gold"}>
                    {t(`knowledge.documents.orphanMode.${value}`)}
                  </Tag>
                ),
              },
              {
                title: t("knowledge.documents.actions"),
                key: "actions",
                fixed: "right",
                width: 176,
                render: (_: unknown, source: KnowledgeCatalogOrphanRecord) => (
                  <Space size={4}>
                    <Button
                      size="small"
                      type="primary"
                      icon={<ImportOutlined />}
                      loading={adoptMutation.isPending}
                      onClick={() => adoptMutation.mutate(source.source_id)}
                    >
                      {t("knowledge.documents.adopt")}
                    </Button>
                    <Button
                      size="small"
                      danger
                      icon={<DeleteOutlined />}
                      onClick={() => {
                        setPurgeTarget({ kind: "orphan", id: source.source_id, title: source.title });
                        setPurgeConfirmation("");
                      }}
                    >
                      {t("common.delete")}
                    </Button>
                  </Space>
                ),
              },
            ]}
          />
        </section>
      ) : null}

      {documentsQuery.isError ? (
        <Alert type="error" showIcon title={t("knowledge.documents.loadFailed")} description={userFacingErrorMessage(documentsQuery.error, t)} />
      ) : null}
      {documentsQuery.hasNextPage ? (
        <Button
          size="small"
          onClick={() => void documentsQuery.fetchNextPage()}
          loading={documentsQuery.isFetchingNextPage}
          disabled={documentsQuery.isFetchingNextPage}
        >
          {t("common.loadMore")}
        </Button>
      ) : null}
      <Table<KnowledgeDocumentRecord>
        className="knowledge-document-table"
        rowKey="document_id"
        loading={documentsQuery.isLoading || documentsQuery.isFetchingNextPage}
        dataSource={allDocuments}
        columns={columns}
        pagination={documentPagination}
        scroll={{ x: 860 }}
        locale={{ emptyText: <Empty description={t("knowledge.documents.empty")} /> }}
      />

      <Modal
        destroyOnHidden
        open={Boolean(purgeTarget)}
        title={t("knowledge.documents.purgeTitle")}
        okText={t("knowledge.documents.purge")}
        cancelText={t("common.cancel")}
        okButtonProps={{
          danger: true,
          disabled: purgeConfirmation.trim() !== purgeTarget?.id,
        }}
        confirmLoading={purgeMutation.isPending}
        onCancel={() => {
          setPurgeTarget(null);
          setPurgeConfirmation("");
        }}
        onOk={() => {
          if (purgeTarget) purgeMutation.mutate(purgeTarget);
        }}
      >
        <Alert
          type="error"
          showIcon
          title={purgeTarget?.title || purgeTarget?.id}
          description={t("knowledge.documents.purgeDescription")}
        />
        <Form layout="vertical" className="knowledge-purge-form">
          <Form.Item label={t("knowledge.documents.purgeConfirmLabel")}>
            <Input
              value={purgeConfirmation}
              placeholder={purgeTarget?.id}
              onChange={(event) => setPurgeConfirmation(event.target.value)}
            />
          </Form.Item>
        </Form>
      </Modal>

      <Drawer
        destroyOnHidden
        size="min(920px, 94vw)"
        open={gcDrawerOpen}
        title={t("knowledge.documents.gcTitle")}
        onClose={() => setGcDrawerOpen(false)}
        extra={(
          <Button
            icon={<ReloadOutlined />}
            loading={objectGcPreviewQuery.isFetching}
            onClick={() => void objectGcPreviewQuery.refetch()}
          >
            {t("common.refresh")}
          </Button>
        )}
      >
        <Alert
          type="warning"
          showIcon
          title={t("knowledge.documents.gcSafetyTitle")}
          description={t("knowledge.documents.gcSafetyDescription")}
        />
        {objectGcPreviewQuery.isError ? (
          <Alert
            type="error"
            showIcon
            title={t("knowledge.documents.gcPreviewFailed")}
            description={userFacingErrorMessage(objectGcPreviewQuery.error, t)}
          />
        ) : null}
        <Descriptions column={{ xs: 1, sm: 2, lg: 4 }} size="small" className="knowledge-gc-summary">
          <Descriptions.Item label={t("knowledge.documents.gcScanned")}>{objectGcPreviewQuery.data?.scanned_object_count ?? "-"}</Descriptions.Item>
          <Descriptions.Item label={t("knowledge.documents.gcReferenced")}>{objectGcPreviewQuery.data?.referenced_object_count ?? "-"}</Descriptions.Item>
          <Descriptions.Item label={t("knowledge.documents.gcCandidates")}>{objectGcPreviewQuery.data?.candidate_count ?? "-"}</Descriptions.Item>
          <Descriptions.Item label={t("knowledge.documents.gcBytes")}>{formatBytes(objectGcPreviewQuery.data?.candidate_bytes || 0)}</Descriptions.Item>
        </Descriptions>
        <Table
          rowKey="uri"
          size="small"
          loading={objectGcPreviewQuery.isLoading}
          dataSource={objectGcPreviewQuery.data?.candidates || []}
          pagination={gcPaging.pagination}
          scroll={{ x: 760 }}
          rowSelection={{
            selectedRowKeys: gcSelectedUris,
            onChange: (keys) => setGcSelectedUris(keys.map(String)),
          }}
          columns={[
            { title: t("knowledge.documents.gcNamespace"), dataIndex: "namespace", width: 110 },
            {
              title: t("knowledge.documents.gcObject"),
              dataIndex: "uri",
              ellipsis: true,
              render: (uri: string) => <Tooltip title={uri}><span>{uri}</span></Tooltip>,
            },
            {
              title: t("knowledge.documents.gcSize"),
              dataIndex: "byte_size",
              width: 110,
              render: (value: number) => formatBytes(value),
            },
            {
              title: t("knowledge.documents.gcModified"),
              dataIndex: "last_modified",
              width: 180,
              render: (value: string) => formatTimestamp(value),
            },
          ]}
          locale={{ emptyText: <Empty description={t("knowledge.documents.gcEmpty")} /> }}
        />
        <Form layout="vertical" className="knowledge-purge-form">
          <Form.Item label={t("knowledge.documents.gcConfirmLabel")} required>
            <Input
              value={gcConfirmation}
              placeholder={t("knowledge.documents.gcConfirmPhrase")}
              onChange={(event) => setGcConfirmation(event.target.value)}
            />
          </Form.Item>
          <Form.Item label={t("knowledge.documents.gcReasonLabel")} required>
            <Input.TextArea
              value={gcReason}
              rows={3}
              maxLength={500}
              showCount
              onChange={(event) => setGcReason(event.target.value)}
            />
          </Form.Item>
          <Button
            danger
            type="primary"
            icon={<DeleteOutlined />}
            loading={objectGcMutation.isPending}
            disabled={
              !gcSelectedUris.length
              || gcConfirmation.trim() !== "DELETE UNUSED OBJECTS"
              || !gcReason.trim()
            }
            onClick={() => objectGcMutation.mutate()}
          >
            {t("knowledge.documents.gcDeleteSelected", { count: gcSelectedUris.length })}
          </Button>
        </Form>
      </Drawer>

      <Drawer
        destroyOnHidden
        size="min(880px, 92vw)"
        open={Boolean(selectedDocumentId)}
        onClose={() => {
          setSelectedDocumentId("");
          setSelectedVersion(undefined);
        }}
        title={detail?.document.title || t("knowledge.documents.details")}
        extra={
          detail ? (
            <Button
              icon={<CloudDownloadOutlined />}
              href={api.knowledgeDocumentContentUrl(detail.document.document_id, selectedVersion)}
            >
              {t("knowledge.documents.downloadOriginal")}
            </Button>
          ) : null
        }
      >
        {detailQuery.isError ? (
          <Alert type="error" showIcon title={t("knowledge.documents.detailFailed")} description={userFacingErrorMessage(detailQuery.error, t)} />
        ) : detail ? (
          <Tabs items={drawerTabs} destroyOnHidden />
        ) : null}
      </Drawer>

      <Modal
        destroyOnHidden
        title={t("knowledge.documents.importUrl")}
        open={urlModalOpen}
        onCancel={() => setUrlModalOpen(false)}
        onOk={() => void urlForm.validateFields().then((values) => urlMutation.mutate(values))}
        confirmLoading={urlMutation.isPending}
        okText={t("knowledge.documents.fetchAndIndex")}
      >
        <Form form={urlForm} layout="vertical" requiredMark={false}>
          <Form.Item name="url" label={t("knowledge.documents.url")} rules={[{ required: true }, { type: "url" }]}>
            <Input placeholder={t("knowledge.documents.urlPlaceholder")} />
          </Form.Item>
          <Form.Item name="title" label={t("knowledge.documents.optionalTitle")}>
            <Input />
          </Form.Item>
          <Form.Item name="tags" label={t("knowledge.documents.tags")}>
            <Input placeholder={t("knowledge.documents.tagsPlaceholder")} />
          </Form.Item>
          <Alert type="info" showIcon title={t("knowledge.documents.networkTrustNotice")} />
        </Form>
      </Modal>

      <Modal
        destroyOnHidden
        title={t("knowledge.documents.createMarkdown")}
        open={markdownModalOpen}
        onCancel={() => setMarkdownModalOpen(false)}
        onOk={() =>
          void markdownForm.validateFields().then(async (values) => {
            const form = new FormData();
            const filename = `${slug(values.title) || "knowledge-note"}.md`;
            form.append("file", new File([values.body], filename, { type: "text/markdown" }));
            form.append("actor_id", "operator");
            form.append("title", values.title);
            form.append("tags", values.tags || "");
            await uploadMutation.mutateAsync(form);
            markdownForm.resetFields();
            setMarkdownModalOpen(false);
          })
        }
        confirmLoading={uploadMutation.isPending}
        okText={t("knowledge.documents.createAndIndex")}
        width={760}
      >
        <Form form={markdownForm} layout="vertical" requiredMark={false}>
          <Form.Item name="title" label={t("knowledge.documents.optionalTitle")} rules={[{ required: true }]}>
            <Input />
          </Form.Item>
          <Form.Item name="body" label={t("knowledge.documents.markdownLabel")} rules={[{ required: true }]}>
            <Input.TextArea rows={14} placeholder={t("knowledge.documents.markdownPlaceholder")} />
          </Form.Item>
          <Form.Item name="tags" label={t("knowledge.documents.tags")}>
            <Input placeholder={t("knowledge.documents.tagsPlaceholder")} />
          </Form.Item>
        </Form>
      </Modal>
    </section>
  );
}

function VersionTable({
  versions,
  activeVersion,
  t,
  onPreview,
  onRollback,
  onRetry,
  onCleanup,
  busy,
}: {
  versions: KnowledgeDocumentVersionRecord[];
  activeVersion?: number | null;
  t: (key: string) => string;
  onPreview: (version: number) => void;
  onRollback: (version: number) => void;
  onRetry: (version: number) => void;
  onCleanup: (version: number) => void;
  busy: boolean;
}) {
  return (
    <Table<KnowledgeDocumentVersionRecord>
      rowKey="version"
      size="small"
      pagination={false}
      dataSource={versions}
      scroll={{ x: 980 }}
      columns={[
        {
          title: t("knowledge.documents.version"),
          dataIndex: "version",
          width: 92,
          render: (version: number) => (
            <Space size={4}>
              <span>v{version}</span>
              {version === activeVersion ? <Tag color="green">{t("knowledge.documents.current")}</Tag> : null}
            </Space>
          ),
        },
        {
          title: t("knowledge.documents.status"),
          dataIndex: "status",
          width: 120,
          render: (status: KnowledgeDocumentVersionRecord["status"]) => <Tag color={statusColor(status)}>{t(statusLabelKey(status))}</Tag>,
        },
        { title: t("knowledge.documents.parser"), dataIndex: "parser", width: 130, render: (value?: string) => value || "-" },
        { title: t("knowledge.documents.chunks"), dataIndex: "chunk_count", width: 90 },
        {
          title: t("knowledge.documents.error"),
          dataIndex: "error_message",
          width: 280,
          ellipsis: { showTitle: false },
          render: (value: string | null | undefined, version: KnowledgeDocumentVersionRecord) => {
            if (version.status !== "failed" && version.status !== "degraded") {
              return "-";
            }
            const message = value?.trim() || t("knowledge.documents.errorUnavailable");
            return <Tooltip title={message}><span>{message}</span></Tooltip>;
          },
        },
        {
          title: t("knowledge.documents.actions"),
          key: "actions",
          fixed: "right",
          width: 150,
          render: (_: unknown, version: KnowledgeDocumentVersionRecord) => (
            <Space size={4}>
              <Tooltip title={t("knowledge.documents.previewVersion")}>
                <Button
                  type="text"
                  aria-label={t("knowledge.documents.previewVersion")}
                  icon={<FileSearchOutlined />}
                  onClick={() => onPreview(version.version)}
                />
              </Tooltip>
              {version.status === "failed" || version.status === "degraded" ? (
                <>
                  <Tooltip title={t("knowledge.documents.retry")}>
                    <Button
                      type="text"
                      aria-label={t("knowledge.documents.retry")}
                      icon={<ReloadOutlined />}
                      loading={busy}
                      onClick={() => onRetry(version.version)}
                    />
                  </Tooltip>
                  {version.status === "failed" && version.version !== activeVersion && versions.length > 1 ? (
                    <Popconfirm
                      title={t("knowledge.documents.cleanFailedConfirm")}
                      okText={t("common.confirm")}
                      cancelText={t("common.cancel")}
                      onConfirm={() => onCleanup(version.version)}
                    >
                      <Tooltip title={t("knowledge.documents.cleanFailedVersion")}>
                        <Button
                          type="text"
                          danger
                          aria-label={t("knowledge.documents.cleanFailedVersion")}
                          icon={<DeleteOutlined />}
                          loading={busy}
                        />
                      </Tooltip>
                    </Popconfirm>
                  ) : null}
                </>
              ) : version.version !== activeVersion ? (
                <Popconfirm
                  title={t("knowledge.documents.confirmRollback")}
                  okText={t("knowledge.graphCandidates.confirm")}
                  cancelText={t("common.cancel")}
                  onConfirm={() => onRollback(version.version)}
                >
                  <Tooltip title={t("knowledge.documents.rollback")}>
                    <Button
                      type="text"
                      aria-label={t("knowledge.documents.rollback")}
                      icon={<UndoOutlined />}
                      loading={busy}
                    />
                  </Tooltip>
                </Popconfirm>
              ) : null}
            </Space>
          ),
        },
      ]}
    />
  );
}

function DocumentMetadata({
  document,
  version,
  t,
}: {
  document: KnowledgeDocumentRecord;
  version?: KnowledgeDocumentVersionRecord;
  t: (key: string) => string;
}) {
  return (
    <>
      <Descriptions column={1} size="small" bordered>
        <Descriptions.Item label={t("knowledge.documents.sourceId")}>{document.source_id}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.trust")}>{knowledgeValueLabel(document.trust_level, t)}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.objectHash")}>{version?.object_sha256 || "-"}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.contentType")}>{version?.content_type || "-"}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.pages")}>{version?.page_count || 0}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.objectUri")}>{version?.object_uri || "-"}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.nextRefresh")}>{knowledgeMetadataValue(document.metadata.next_refresh_at, t)}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.refreshState")}>{knowledgeMetadataValue(document.metadata.refresh_state, t)}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.refreshFailures")}>{knowledgeMetadataValue(document.metadata.refresh_failure_count, t)}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.lastRefreshError")}>{knowledgeMetadataValue(document.metadata.last_refresh_error, t)}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.replication")}>
          <Space size={[4, 4]} wrap>
            {replicationLaneStatus(version).map(({ lane, status }) => (
              <Tag key={lane} color={replicationLaneTagColor(status)}>
                {knowledgeReplicationLaneLabel(lane, t)}: {knowledgeReplicationStatusLabel(status, t)}
              </Tag>
            ))}
          </Space>
        </Descriptions.Item>
      </Descriptions>
      {version?.warnings.length ? (
        <Alert className="knowledge-document-warning" type="warning" showIcon title={version.warnings.join("; ")} />
      ) : null}
    </>
  );
}

function IngestionJobTable({ jobs, t }: { jobs: KnowledgeIngestionJobRecord[]; t: (key: string) => string }) {
  return (
    <Table<KnowledgeIngestionJobRecord>
      rowKey="job_id"
      size="small"
      pagination={false}
      dataSource={jobs}
      scroll={{ x: 760 }}
      locale={{ emptyText: <Empty description={t("knowledge.documents.noJobs")} /> }}
      columns={[
        { title: t("knowledge.documents.version"), dataIndex: "version", width: 90, render: (value: number) => `v${value}` },
        {
          title: t("knowledge.documents.stage"),
          dataIndex: "stage",
          width: 150,
          render: (value: string) => t(`knowledge.documents.job.stage.${value}`),
        },
        {
          title: t("knowledge.documents.status"),
          dataIndex: "status",
          width: 120,
          render: (value: string) => <Tag>{t(`knowledge.documents.job.status.${value}`)}</Tag>,
        },
        { title: t("knowledge.documents.attempts"), dataIndex: "attempts", width: 90 },
        {
          title: t("knowledge.documents.updatedAt"),
          dataIndex: "updated_at",
          width: 180,
          render: (value: string) => formatTimestamp(value),
        },
        {
          title: t("knowledge.documents.error"),
          key: "error",
          render: (_: unknown, job: KnowledgeIngestionJobRecord) => job.error_message || job.error_type || "-",
        },
      ]}
    />
  );
}

function replicationLaneStatus(
  version?: KnowledgeDocumentVersionRecord,
): { lane: string; status: string }[] {
  if (!version) return [];
  const preferred = ["vector_index", "search_index", "knowledge_graph", "graph_candidate_extraction"];
  const entries = Object.entries(version.replication || {});
  const ordered = [
    ...entries.filter(([name]) => preferred.includes(name)),
    ...entries.filter(([name]) => !preferred.includes(name)),
  ];
  return ordered.map(([lane, detail]) => ({
    lane,
    status: String(detail.status || "unknown"),
  }));
}

function replicationLaneTagColor(status: string): string {
  if (status === "synced") return "green";
  if (status === "failed") return "red";
  if (status === "skipped_scale") return "gold";
  if (status === "pending" || status === "building") return "blue";
  if (status === "disabled") return "default";
  return "default";
}

function selectedVersionRecord(detail: KnowledgeDocumentDetailResponse, version?: number) {
  return detail.versions.find((item) => item.version === (version || detail.document.latest_version));
}

function splitTags(value?: string): string[] {
  return (value || "").split(",").map((item) => item.trim().toLowerCase()).filter(Boolean);
}

function slug(value: string): string {
  return value.toLowerCase().trim().replace(/[^a-z0-9_.-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 120);
}

function statusLabelKey(status: KnowledgeDocumentRecord["status"]): string {
  return `knowledge.documents.status.${status}`;
}

function statusColor(status: KnowledgeDocumentRecord["status"]): string {
  if (status === "active") return "green";
  if (status === "degraded") return "gold";
  if (status === "failed") return "red";
  if (status === "disabled" || status === "superseded") return "default";
  return "blue";
}

function formatBytes(value: number): string {
  if (!Number.isFinite(value) || value <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB"];
  const exponent = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1);
  const scaled = value / (1024 ** exponent);
  return `${scaled >= 10 || exponent === 0 ? scaled.toFixed(0) : scaled.toFixed(1)} ${units[exponent]}`;
}

function isProcessingDocumentStatus(status: KnowledgeDocumentVersionRecord["status"]): boolean {
  return status === "uploaded" || status === "extracting" || status === "indexing";
}
