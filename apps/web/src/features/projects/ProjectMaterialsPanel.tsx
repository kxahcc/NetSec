import { useState, type ComponentProps } from "react";
import { App as AntApp, Alert, Button, Empty, Input, Modal, Popconfirm, Space, Tag, Typography, Upload } from "antd";
import { CloudUploadOutlined, DeleteOutlined, GithubOutlined, ReloadOutlined } from "@ant-design/icons";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { formatCount } from "../../product/number-format";
import { formatTimestamp } from "../../product/time-format";
import { formatRuntimeV3Bytes } from "../../components/runtime-v3-format";
import type { ProjectMaterialListResponse, ProjectMaterialRecord } from "../../types/product-v3";

const { Text } = Typography;

function materialKindTone(kind: ProjectMaterialRecord["kind"]) {
  if (kind === "git_repository") return "blue";
  if (kind === "archive") return "purple";
  return "default";
}

export function ProjectMaterialsPanel({ projectId }: { projectId: string }) {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const queryClient = useQueryClient();
  const [gitOpen, setGitOpen] = useState(false);
  const [gitUrl, setGitUrl] = useState("");
  const [gitRef, setGitRef] = useState("");
  const [gitName, setGitName] = useState("");
  const [gitError, setGitError] = useState("");
  const queryKey = ["netsec", "projects", projectId, "materials"] as const;
  const materialsQuery = useQuery({
    queryKey,
    queryFn: () => api.projectMaterials(projectId) as Promise<ProjectMaterialListResponse>,
    enabled: Boolean(projectId),
  });
  const uploadMutation = useMutation({
    mutationFn: (form: FormData) => api.uploadProjectMaterial(projectId, form) as Promise<ProjectMaterialRecord>,
    onSuccess: async (record) => {
      message.success(L("r3.projects.materials.uploaded", { name: record.name }));
      await queryClient.invalidateQueries({ queryKey });
    },
    onError: (error) => message.error(error instanceof Error ? error.message : L("r3.projects.materials.uploadFailed")),
  });
  const gitMutation = useMutation({
    mutationFn: (payload: { repository_url: string; ref: string; name: string }) =>
      api.importProjectGitMaterial(projectId, payload) as Promise<ProjectMaterialRecord>,
    onSuccess: async (record) => {
      message.success(L("r3.projects.materials.imported", { name: record.name }));
      setGitOpen(false);
      setGitUrl("");
      setGitRef("");
      setGitName("");
      setGitError("");
      await queryClient.invalidateQueries({ queryKey });
    },
    onError: (error) => {
      const detail = error instanceof Error ? error.message : L("r3.projects.materials.importFailed");
      setGitError(detail);
      message.error(detail);
    },
  });
  const archiveMutation = useMutation({
    mutationFn: (record: ProjectMaterialRecord) => api.archiveProjectMaterial(projectId, record.material_id) as Promise<ProjectMaterialRecord>,
    onSuccess: async (record) => {
      message.success(L("r3.projects.materials.archived", { name: record.name }));
      await queryClient.invalidateQueries({ queryKey });
    },
    onError: (error) => message.error(error instanceof Error ? error.message : L("r3.projects.materials.archiveFailed")),
  });

  const materials = materialsQuery.data?.materials || [];
  const totalFiles = materials.reduce((sum, item) => sum + Number(item.file_count || 0), 0);
  const repositoryCount = materials.filter((item) => item.kind === "git_repository").length;
  const totalBytes = materials.reduce((sum, item) => sum + Number(item.size_bytes || 0), 0);

  const uploadRequest: NonNullable<ComponentProps<typeof Upload>["customRequest"]> = async ({ file, onSuccess, onError }) => {
    const uploadFile = file as File;
    const form = new FormData();
    form.append("file", uploadFile, uploadFile.name);
    form.append("display_name", uploadFile.name);
    try {
      const result = await uploadMutation.mutateAsync(form);
      onSuccess?.(result);
    } catch (error) {
      onError?.(error instanceof Error ? error : new Error(String(error)));
    }
  };

  function submitGitImport() {
    const repositoryUrl = gitUrl.trim();
    if (!repositoryUrl) {
      setGitError(L("r3.projects.materials.gitUrlRequired"));
      return;
    }
    setGitError("");
    gitMutation.mutate({
      repository_url: repositoryUrl,
      ref: gitRef.trim(),
      name: gitName.trim(),
    });
  }

  return (
    <>
      <section className="panel r3-project-materials-card">
        <div className="panel-head">
          <div>
            <p className="eyebrow">{L("r3.projects.materials.title")}</p>
            <h2>{L("r3.projects.materials.title")}</h2>
            <Text type="secondary">{L("r3.projects.materials.description")}</Text>
          </div>
          <Space wrap>
            <Button icon={<ReloadOutlined />} loading={materialsQuery.isFetching} onClick={() => void materialsQuery.refetch()}>
              {L("r3.common.refresh")}
            </Button>
            <Button icon={<GithubOutlined />} onClick={() => { setGitError(""); setGitOpen(true); }}>
              {L("r3.projects.materials.gitImport")}
            </Button>
            <Upload showUploadList={false} customRequest={uploadRequest} disabled={uploadMutation.isPending}>
              <Button type="primary" icon={<CloudUploadOutlined />} loading={uploadMutation.isPending}>
                {L("r3.projects.materials.upload")}
              </Button>
            </Upload>
          </Space>
        </div>

        <div className="r3-metric-strip r3-material-metrics">
          <div><strong>{formatCount(materials.length)}</strong><span>{L("r3.projects.materials.metricCount")}</span></div>
          <div><strong>{formatCount(totalFiles)}</strong><span>{L("r3.projects.materials.metricFiles")}</span></div>
          <div><strong>{formatCount(repositoryCount)}</strong><span>{L("r3.projects.materials.metricRepos")}</span></div>
          <div><strong>{formatRuntimeV3Bytes(totalBytes)}</strong><span>{L("r3.projects.materials.metricSize")}</span></div>
        </div>

        <p className="settings-field-hint">{L("r3.projects.materials.uploadHint")}</p>
        {materialsQuery.isError ? (
          <Alert
            type="warning"
            showIcon
            message={L("r3.projects.materials.loadFailed")}
            description={userFacingErrorMessage(materialsQuery.error, L)}
            action={<Button size="small" onClick={() => void materialsQuery.refetch()}>{L("r3.common.retry")}</Button>}
          />
        ) : materials.length ? (
          <div className="r3-material-list">
            {materials.map((material) => (
              <article className="r3-material-row" key={material.material_id}>
                <div className="r3-material-main">
                  <Space wrap size={6}>
                    <strong>{material.name}</strong>
                    <Tag color={materialKindTone(material.kind)}>{L(`r3.projects.materials.kind.${material.kind}`)}</Tag>
                    <Tag>{L(`r3.projects.materials.source.${material.source_kind}`)}</Tag>
                  </Space>
                  <div className="r3-material-meta">
                    {material.kind === "git_repository" ? (
                      <>
                        <span>{material.repository_url}</span>
                        {material.resolved_commit ? <span>{L("r3.projects.materials.commit")}: {material.resolved_commit.slice(0, 12)}</span> : null}
                      </>
                    ) : (
                      <span>{material.filename}</span>
                    )}
                    <span>{formatRuntimeV3Bytes(Number(material.size_bytes || 0))}</span>
                    <span>{formatCount(Number(material.file_count || 0))} {L("r3.projects.materials.metricFiles")}</span>
                    <span>{formatTimestamp(material.created_at)}</span>
                    <span>{L("r3.projects.materials.createdBy")}: {material.created_by}</span>
                  </div>
                </div>
                <Popconfirm
                  title={L("r3.projects.materials.archiveConfirm")}
                  onConfirm={() => archiveMutation.mutate(material)}
                >
                  <Button danger type="text" icon={<DeleteOutlined />} loading={archiveMutation.isPending && archiveMutation.variables?.material_id === material.material_id}>
                    {L("r3.projects.materials.archive")}
                  </Button>
                </Popconfirm>
              </article>
            ))}
          </div>
        ) : (
          <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r3.projects.materials.empty")} />
        )}
      </section>

      <Modal
        open={gitOpen}
        title={L("r3.projects.materials.gitImport")}
        okText={L("r3.projects.materials.gitSubmit")}
        cancelText={L("r3.common.cancel")}
        confirmLoading={gitMutation.isPending}
        onOk={submitGitImport}
        onCancel={() => setGitOpen(false)}
        destroyOnHidden
      >
        <div className="r3-material-git-form">
          <label>
            <span>{L("r3.projects.materials.gitUrl")}</span>
            <Input
              value={gitUrl}
              placeholder="https://github.com/owner/repository.git"
              onChange={(event) => setGitUrl(event.target.value)}
            />
          </label>
          <label>
            <span>{L("r3.projects.materials.gitRef")}</span>
            <Input value={gitRef} placeholder="main" onChange={(event) => setGitRef(event.target.value)} />
          </label>
          <label>
            <span>{L("r3.projects.materials.gitName")}</span>
            <Input value={gitName} onChange={(event) => setGitName(event.target.value)} />
          </label>
          {gitError ? <Alert type="error" showIcon message={gitError} /> : null}
        </div>
      </Modal>
    </>
  );
}
