import {
  CloudDownloadOutlined,
  CloudUploadOutlined,
  FileSearchOutlined,
  FileAddOutlined,
  GlobalOutlined,
  PauseCircleOutlined,
  PlayCircleOutlined,
  ReloadOutlined,
  StopOutlined,
  SyncOutlined,
  UndoOutlined,
} from "@ant-design/icons";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Alert,
  App,
  Button,
  Descriptions,
  Drawer,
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
import { useMemo, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { netsecQueryKeys } from "../../product/query-keys";
import type {
  KnowledgeDocumentDetailResponse,
  KnowledgeDocumentListResponse,
  KnowledgeDocumentMutationResponse,
  KnowledgeDocumentRefreshResponse,
  KnowledgeDocumentPreviewResponse,
  KnowledgeDocumentRecord,
  KnowledgeDocumentVersionRecord,
  KnowledgeIngestionJobRecord,
} from "../../types";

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

export function KnowledgeDocumentWorkspace() {
  const { t } = useI18n();
  const { message } = App.useApp();
  const queryClient = useQueryClient();
  const [selectedDocumentId, setSelectedDocumentId] = useState("");
  const [selectedVersion, setSelectedVersion] = useState<number | undefined>();
  const [urlModalOpen, setUrlModalOpen] = useState(false);
  const [markdownModalOpen, setMarkdownModalOpen] = useState(false);
  const [urlForm] = Form.useForm<UrlForm>();
  const [markdownForm] = Form.useForm<MarkdownForm>();

  const documentsQuery = useQuery({
    queryKey: netsecQueryKeys.global.knowledgeDocuments,
    queryFn: () => api.knowledgeDocuments() as Promise<KnowledgeDocumentListResponse>,
    refetchInterval: (query) =>
      query.state.data?.documents.some((document) => isProcessingDocumentStatus(document.latest.status))
        ? 2500
        : false,
  });
  const detailQuery = useQuery({
    queryKey: netsecQueryKeys.global.knowledgeDocument(selectedDocumentId),
    queryFn: () => api.knowledgeDocument(selectedDocumentId) as Promise<KnowledgeDocumentDetailResponse>,
    enabled: Boolean(selectedDocumentId),
    refetchInterval: (query) =>
      query.state.data?.jobs.some((job) => job.status === "queued" || job.status === "running")
        ? 2000
        : false,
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
      documentId
        ? queryClient.invalidateQueries({ queryKey: netsecQueryKeys.global.knowledgeDocument(documentId) })
        : Promise.resolve(),
    ]);
  };

  const uploadMutation = useMutation({
    mutationFn: (formData: FormData) => api.uploadKnowledgeDocument(formData) as Promise<KnowledgeDocumentMutationResponse>,
    onSuccess: async (result) => {
      await refreshKnowledge(result.document.document_id);
      setSelectedDocumentId(result.document.document_id);
      setSelectedVersion(result.version.version);
      void message.success(
        result.version.status === "failed"
          ? t("knowledge.documents.ingestFailed")
          : isProcessingDocumentStatus(result.version.status)
            ? t("knowledge.documents.ingestQueued")
            : t("knowledge.documents.uploaded"),
      );
    },
    onError: (error) => void message.error(error instanceof Error ? error.message : t("knowledge.documents.uploadFailed")),
  });
  const urlMutation = useMutation({
    mutationFn: (values: UrlForm) =>
      api.ingestKnowledgeUrl({
        actor_id: "operator",
        url: values.url,
        title: values.title || null,
        tags: splitTags(values.tags),
      }) as Promise<KnowledgeDocumentMutationResponse>,
    onSuccess: async (result) => {
      setUrlModalOpen(false);
      urlForm.resetFields();
      await refreshKnowledge(result.document.document_id);
      setSelectedDocumentId(result.document.document_id);
      setSelectedVersion(result.version.version);
      void message.success(
        isProcessingDocumentStatus(result.version.status)
          ? t("knowledge.documents.ingestQueued")
          : t("knowledge.documents.urlImported"),
      );
    },
    onError: (error) => void message.error(error instanceof Error ? error.message : t("knowledge.documents.urlImportFailed")),
  });
  const statusMutation = useMutation({
    mutationFn: ({ documentId, status }: { documentId: string; status: "active" | "disabled" }) =>
      api.updateKnowledgeDocumentStatus(documentId, {
        actor_id: "operator",
        status,
        reason: "Operator updated document availability from the Knowledge workspace.",
      }) as Promise<KnowledgeDocumentRecord>,
    onSuccess: async (document) => {
      await refreshKnowledge(document.document_id);
      void message.success(t(statusLabelKey(document.status)));
    },
    onError: (error) => void message.error(error instanceof Error ? error.message : t("knowledge.documents.statusFailed")),
  });
  const rollbackMutation = useMutation({
    mutationFn: ({ documentId, version }: { documentId: string; version: number }) =>
      api.rollbackKnowledgeDocument(documentId, {
        actor_id: "operator",
        version,
        reason: "Operator restored a reviewed Knowledge document version.",
      }) as Promise<KnowledgeDocumentMutationResponse>,
    onSuccess: async (result) => {
      await refreshKnowledge(result.document.document_id);
      setSelectedVersion(result.version.version);
      void message.success(t("knowledge.documents.rollbackPublished"));
    },
    onError: (error) => void message.error(error instanceof Error ? error.message : t("knowledge.documents.rollbackFailed")),
  });
  const retryMutation = useMutation({
    mutationFn: ({ documentId, version }: { documentId: string; version: number }) =>
      api.retryKnowledgeDocument(documentId, version) as Promise<KnowledgeDocumentMutationResponse>,
    onSuccess: async (result) => {
      await refreshKnowledge(result.document.document_id);
      setSelectedVersion(result.version.version);
      void message.success(t("knowledge.documents.retryCompleted"));
    },
    onError: (error) => void message.error(error instanceof Error ? error.message : t("knowledge.documents.retryFailed")),
  });
  const refreshNowMutation = useMutation({
    mutationFn: (documentId: string) =>
      api.refreshKnowledgeDocument(documentId) as Promise<KnowledgeDocumentRefreshResponse>,
    onSuccess: async (result) => {
      await refreshKnowledge(result.document.document_id);
      void message.success(
        result.outcome === "not_modified"
          ? t("knowledge.documents.refreshNotModified")
          : t("knowledge.documents.refreshUpdated"),
      );
    },
    onError: (error) => void message.error(error instanceof Error ? error.message : t("knowledge.documents.refreshFailed")),
  });
  const refreshControlMutation = useMutation({
    mutationFn: ({ documentId, paused }: { documentId: string; paused: boolean }) =>
      api.controlKnowledgeDocumentRefresh(documentId, {
        actor_id: "operator",
        paused,
        reason: paused ? "Operator paused automatic URL refresh." : "Operator resumed automatic URL refresh.",
      }) as Promise<KnowledgeDocumentRecord>,
    onSuccess: async (document) => {
      await refreshKnowledge(document.document_id);
      void message.success(
        document.metadata.refresh_paused
          ? t("knowledge.documents.refreshPaused")
          : t("knowledge.documents.refreshResumed"),
      );
    },
    onError: (error) => void message.error(error instanceof Error ? error.message : t("knowledge.documents.refreshControlFailed")),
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
        render: (value: string) => new Date(value).toLocaleString(),
      },
      {
        title: t("knowledge.documents.actions"),
        key: "actions",
        width: 196,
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
            {document.source_type === "web" ? (
              <>
                <Tooltip title={t("knowledge.documents.refreshNow")}>
                  <Button
                    type="text"
                    icon={<SyncOutlined />}
                    loading={refreshNowMutation.isPending}
                    onClick={() => refreshNowMutation.mutate(document.document_id)}
                  />
                </Tooltip>
                <Tooltip
                  title={
                    document.metadata.refresh_paused
                      ? t("knowledge.documents.resumeRefresh")
                      : t("knowledge.documents.pauseRefresh")
                  }
                >
                  <Button
                    type="text"
                    icon={document.metadata.refresh_paused ? <PlayCircleOutlined /> : <PauseCircleOutlined />}
                    loading={refreshControlMutation.isPending}
                    onClick={() =>
                      refreshControlMutation.mutate({
                        documentId: document.document_id,
                        paused: !Boolean(document.metadata.refresh_paused),
                      })
                    }
                  />
                </Tooltip>
              </>
            ) : null}
            <Tooltip title={document.status === "disabled" ? t("knowledge.documents.enable") : t("knowledge.documents.disable")}>
              <Button
                type="text"
                icon={document.status === "disabled" ? <ReloadOutlined /> : <StopOutlined />}
                loading={statusMutation.isPending}
                onClick={() =>
                  statusMutation.mutate({
                    documentId: document.document_id,
                    status: document.status === "disabled" ? "active" : "disabled",
                  })
                }
              />
            </Tooltip>
          </Space>
        ),
      },
    ],
    [refreshControlMutation, refreshNowMutation, statusMutation, t],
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
              busy={rollbackMutation.isPending || retryMutation.isPending}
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
          <p className="eyebrow">Knowledge</p>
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
          <Button icon={<ReloadOutlined />} onClick={() => void documentsQuery.refetch()} loading={documentsQuery.isFetching}>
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

      {documentsQuery.isError ? (
        <Alert type="error" showIcon message={t("knowledge.documents.loadFailed")} description={String(documentsQuery.error)} />
      ) : null}
      <Table<KnowledgeDocumentRecord>
        className="knowledge-document-table"
        rowKey="document_id"
        loading={documentsQuery.isLoading}
        dataSource={documentsQuery.data?.documents || []}
        columns={columns}
        pagination={{ pageSize: 10, hideOnSinglePage: true }}
        scroll={{ x: 860 }}
        locale={{ emptyText: <Empty description={t("knowledge.documents.empty")} /> }}
      />

      <Drawer
        width="min(880px, 92vw)"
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
          <Alert type="error" showIcon message={t("knowledge.documents.detailFailed")} description={String(detailQuery.error)} />
        ) : detail ? (
          <Tabs items={drawerTabs} destroyOnHidden />
        ) : null}
      </Drawer>

      <Modal
        title={t("knowledge.documents.importUrl")}
        open={urlModalOpen}
        onCancel={() => setUrlModalOpen(false)}
        onOk={() => void urlForm.validateFields().then((values) => urlMutation.mutate(values))}
        confirmLoading={urlMutation.isPending}
        okText={t("knowledge.documents.fetchAndIndex")}
      >
        <Form form={urlForm} layout="vertical" requiredMark={false}>
          <Form.Item name="url" label={t("knowledge.documents.url")} rules={[{ required: true }, { type: "url" }]}>
            <Input placeholder="https://example.com/security-guide" />
          </Form.Item>
          <Form.Item name="title" label={t("knowledge.documents.optionalTitle")}>
            <Input />
          </Form.Item>
          <Form.Item name="tags" label={t("knowledge.documents.tags")}>
            <Input placeholder="nginx, web, validation" />
          </Form.Item>
          <Alert type="info" showIcon message={t("knowledge.documents.networkTrustNotice")} />
        </Form>
      </Modal>

      <Modal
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
          <Form.Item name="body" label="Markdown" rules={[{ required: true }]}>
            <Input.TextArea rows={14} placeholder="# Security note" />
          </Form.Item>
          <Form.Item name="tags" label={t("knowledge.documents.tags")}>
            <Input placeholder="web, validation, evidence" />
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
  busy,
}: {
  versions: KnowledgeDocumentVersionRecord[];
  activeVersion?: number | null;
  t: (key: string) => string;
  onPreview: (version: number) => void;
  onRollback: (version: number) => void;
  onRetry: (version: number) => void;
  busy: boolean;
}) {
  return (
    <Table<KnowledgeDocumentVersionRecord>
      rowKey="version"
      size="small"
      pagination={false}
      dataSource={versions}
      scroll={{ x: 720 }}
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
          title: t("knowledge.documents.actions"),
          key: "actions",
          fixed: "right",
          width: 150,
          render: (_: unknown, version: KnowledgeDocumentVersionRecord) => (
            <Space size={4}>
              <Tooltip title={t("knowledge.documents.previewVersion")}>
                <Button type="text" icon={<FileSearchOutlined />} onClick={() => onPreview(version.version)} />
              </Tooltip>
              {version.status === "failed" || version.status === "degraded" ? (
                <Tooltip title={t("knowledge.documents.retry")}>
                  <Button type="text" icon={<ReloadOutlined />} loading={busy} onClick={() => onRetry(version.version)} />
                </Tooltip>
              ) : version.version !== activeVersion ? (
                <Popconfirm
                  title={t("knowledge.documents.confirmRollback")}
                  okText={t("knowledge.graphCandidates.confirm")}
                  cancelText={t("common.cancel")}
                  onConfirm={() => onRollback(version.version)}
                >
                  <Tooltip title={t("knowledge.documents.rollback")}>
                    <Button type="text" icon={<UndoOutlined />} loading={busy} />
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
        <Descriptions.Item label={t("knowledge.documents.trust")}>{document.trust_level}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.objectHash")}>{version?.object_sha256 || "-"}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.contentType")}>{version?.content_type || "-"}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.pages")}>{version?.page_count || 0}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.objectUri")}>{version?.object_uri || "-"}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.nextRefresh")}>{formatMetadataValue(document.metadata.next_refresh_at)}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.refreshState")}>{formatMetadataValue(document.metadata.refresh_state)}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.refreshFailures")}>{formatMetadataValue(document.metadata.refresh_failure_count)}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.lastRefreshError")}>{formatMetadataValue(document.metadata.last_refresh_error)}</Descriptions.Item>
        <Descriptions.Item label={t("knowledge.documents.replication")}>{replicationSummary(version)}</Descriptions.Item>
      </Descriptions>
      {version?.warnings.length ? (
        <Alert className="knowledge-document-warning" type="warning" showIcon message={version.warnings.join("; ")} />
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
          render: (value: string) => new Date(value).toLocaleString(),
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

function replicationSummary(version?: KnowledgeDocumentVersionRecord): string {
  if (!version) return "-";
  const rows = Object.entries(version.replication || {}).map(([name, detail]) => {
    const status = String(detail.status || "unknown");
    const generation = String(detail.generation_id || detail.index_id || "");
    return `${name}: ${status}${generation ? ` (${generation})` : ""}`;
  });
  return rows.join("; ") || "-";
}

function formatMetadataValue(value: unknown): string {
  if (value === null || value === undefined || value === "") return "-";
  if (typeof value === "boolean") return value ? "true" : "false";
  return String(value);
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

function isProcessingDocumentStatus(status: KnowledgeDocumentVersionRecord["status"]): boolean {
  return status === "uploaded" || status === "extracting" || status === "indexing";
}
