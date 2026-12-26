import { useState, type ComponentProps } from "react";
import { App as AntApp, Alert, Button, Empty, Popconfirm, Space, Tag, Typography, Upload } from "antd";
import { CloudUploadOutlined, DeleteOutlined, EyeOutlined, GithubOutlined, ReloadOutlined } from "@ant-design/icons";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { formatCount } from "../../product/number-format";
import { formatTimestamp } from "../../product/time-format";
import { formatRuntimeV3Bytes } from "../../components/runtime-v3-format";
import type { ProjectMaterialListResponse, ProjectMaterialRecord } from "../../types/product-v3";
import { ProjectMaterialGitImportModal } from "./ProjectMaterialGitImportModal";
import { ProjectMaterialPreviewDrawer } from "./ProjectMaterialPreviewDrawer";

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
  const [previewMaterial, setPreviewMaterial] = useState<ProjectMaterialRecord | null>(null);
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
    onError: (error) => message.error(userFacingErrorMessage(error, L)),
  });
  const retryMutation = useMutation({
    mutationFn: (materialId: string) =>
      api.retryProjectMaterial(projectId, materialId) as Promise<ProjectMaterialRecord>,
    onSuccess: async (record) => {
      message.success(L("r3.projects.materials.retrySucceeded", { name: record.name }));
      await queryClient.invalidateQueries({ queryKey });
    },
    onError: (error) => message.error(userFacingErrorMessage(error, L)),
  });
  const archiveMutation = useMutation({
    mutationFn: (record: ProjectMaterialRecord) => api.archiveProjectMaterial(projectId, record.material_id) as Promise<ProjectMaterialRecord>,
    onSuccess: async (record) => {
      message.success(L("r3.projects.materials.archived", { name: record.name }));
      await queryClient.invalidateQueries({ queryKey });
    },
    onError: (error) => message.error(userFacingErrorMessage(error, L)),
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
  const retryUpload = async (material: ProjectMaterialRecord, file: File) => {
    try {
      const form = new FormData();
      form.append("file", file, file.name);
      form.append("display_name", material.name || file.name);
      const installed = await api.uploadProjectMaterial(projectId, form) as ProjectMaterialRecord;
      await api.archiveProjectMaterial(projectId, material.material_id, "operator", "retried successfully");
      message.success(L("r3.projects.materials.retrySucceeded", { name: installed.name }));
      await queryClient.invalidateQueries({ queryKey });
    } catch (error) {
      message.error(userFacingErrorMessage(error, L));
    }
  };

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
            <Button icon={<GithubOutlined />} onClick={() => setGitOpen(true)}>
              {L("r3.projects.materials.gitImport")}
            </Button>
          </Space>
        </div>

        <Upload.Dragger
          multiple
          showUploadList={false}
          customRequest={uploadRequest}
          className="r3-project-material-dragger r3-material-panel-dragger"
        >
          <p className="ant-upload-drag-icon"><CloudUploadOutlined /></p>
          <p className="ant-upload-text">{L("r3.projects.materials.dropTitle")}</p>
          <p className="ant-upload-hint">{L("r3.projects.materials.uploadHint")}</p>
        </Upload.Dragger>

        <div className="r3-metric-strip r3-material-metrics">
          <div><strong>{formatCount(materials.length)}</strong><span>{L("r3.projects.materials.metricCount")}</span></div>
          <div><strong>{formatCount(totalFiles)}</strong><span>{L("r3.projects.materials.metricFiles")}</span></div>
          <div><strong>{formatCount(repositoryCount)}</strong><span>{L("r3.projects.materials.metricRepos")}</span></div>
          <div><strong>{formatRuntimeV3Bytes(totalBytes)}</strong><span>{L("r3.projects.materials.metricSize")}</span></div>
        </div>

        {materialsQuery.isError ? (
          <Alert
            type="warning"
            showIcon
            title={L("r3.projects.materials.loadFailed")}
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
                    {material.status === "failed" ? (
                      <Tag color="error">{L("r3.projects.materials.failedTag")}</Tag>
                    ) : null}
                  </Space>
                  <div className="r3-material-meta">
                    {material.kind === "git_repository" ? (
                      <>
                        <span>{material.repository_url}</span>
                        {material.resolved_commit ? <span>{L("r3.projects.materials.commit")}: {material.resolved_commit.slice(0, 12)}</span> : null}
                      </>
                    ) : <span>{material.filename}</span>}
                    <span>{formatRuntimeV3Bytes(Number(material.size_bytes || 0))}</span>
                    <span>{formatCount(Number(material.file_count || 0))} {L("r3.projects.materials.metricFiles")}</span>
                    <span>{formatTimestamp(material.created_at)}</span>
                    <span>{L("r3.projects.materials.createdBy")}: {material.created_by}</span>
                    {material.status === "failed" && material.error ? (
                      <span className="r3-material-error">{material.error}</span>
                    ) : null}
                  </div>
                </div>
                <Space size={4} wrap>
                  {material.status === "failed" ? (
                    material.kind === "git_repository" && material.repository_url ? (
                      <Button
                        size="small"
                        loading={retryMutation.isPending && retryMutation.variables === material.material_id}
                        onClick={() => retryMutation.mutate(material.material_id)}
                      >
                        {L("r3.projects.materials.retry")}
                      </Button>
                    ) : material.kind === "git_repository" ? (
                      <Button size="small" onClick={() => setGitOpen(true)}>
                        {L("r3.projects.materials.reimport")}
                      </Button>
                    ) : (
                      <Upload
                        showUploadList={false}
                        beforeUpload={(file) => {
                          void retryUpload(material, file as File);
                          return false;
                        }}
                      >
                        <Button size="small">{L("r3.projects.materials.reupload")}</Button>
                      </Upload>
                    )
                  ) : (
                    <Button type="text" icon={<EyeOutlined />} onClick={() => setPreviewMaterial(material)}>
                      {L("r3.projects.materials.preview")}
                    </Button>
                  )}
                  <Popconfirm
                    title={L("r3.projects.materials.archiveConfirm")}
                    onConfirm={() => archiveMutation.mutate(material)}
                  >
                    <Button danger type="text" icon={<DeleteOutlined />} loading={archiveMutation.isPending && archiveMutation.variables?.material_id === material.material_id}>
                      {L("r3.projects.materials.archive")}
                    </Button>
                  </Popconfirm>
                </Space>
              </article>
            ))}
          </div>
        ) : (
          <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r3.projects.materials.empty")} />
        )}
      </section>

      <ProjectMaterialGitImportModal
        open={gitOpen}
        onImport={(payload) => api.importProjectGitMaterial(projectId, payload) as Promise<ProjectMaterialRecord>}
        onImported={async (record) => {
          message.success(L("r3.projects.materials.imported", { name: record.name }));
          await queryClient.invalidateQueries({ queryKey });
          setGitOpen(false);
        }}
        onCancel={() => setGitOpen(false)}
      />
      <ProjectMaterialPreviewDrawer
        open={Boolean(previewMaterial)}
        projectId={projectId}
        material={previewMaterial}
        onClose={() => setPreviewMaterial(null)}
      />
    </>
  );
}
