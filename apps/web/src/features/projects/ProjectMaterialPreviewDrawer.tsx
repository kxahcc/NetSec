import { FileOutlined, FolderOutlined } from "@ant-design/icons";
import { Alert, Button, Drawer, Empty, Spin, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { formatRuntimeV3Bytes } from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import type {
  ProjectMaterialFilePreview,
  ProjectMaterialPreviewResponse,
  ProjectMaterialRecord,
} from "../../types/product-v3";

const { Text } = Typography;

export function ProjectMaterialPreviewDrawer({
  open,
  projectId,
  material,
  onClose,
}: {
  open: boolean;
  projectId: string;
  material: ProjectMaterialRecord | null;
  onClose: () => void;
}) {
  const { L } = useI18n();
  const [selectedPath, setSelectedPath] = useState("");
  const materialId = material?.material_id || "";
  const previewQuery = useQuery({
    queryKey: ["project-material-preview", projectId, materialId],
    queryFn: () => api.projectMaterialPreview(projectId, materialId) as Promise<ProjectMaterialPreviewResponse>,
    enabled: open && Boolean(projectId && materialId),
  });
  const fileQuery = useQuery({
    queryKey: ["project-material-file-preview", projectId, materialId, selectedPath],
    queryFn: () => api.projectMaterialFilePreview(projectId, materialId, selectedPath) as Promise<ProjectMaterialFilePreview>,
    enabled: open && Boolean(projectId && materialId && selectedPath),
  });
  const entries = previewQuery.data?.entries || [];
  const filePreview = fileQuery.data;
  return (
    <Drawer
      open={open}
      size={760}
      title={material ? `${L("r3.projects.materials.previewTitle")} · ${material.name}` : L("r3.projects.materials.previewTitle")}
      onClose={() => {
        setSelectedPath("");
        onClose();
      }}
    >
      {previewQuery.isLoading ? <Spin /> : null}
      {previewQuery.isError ? (
        <Alert
          type="error"
          showIcon
          title={L("r3.projects.materials.previewFailed")}
          description={userFacingErrorMessage(previewQuery.error, L)}
          action={<Button size="small" onClick={() => void previewQuery.refetch()}>{L("r3.common.retry")}</Button>}
        />
      ) : null}
      {previewQuery.data?.truncated ? (
        <Alert type="warning" showIcon title={L("r3.projects.materials.previewTruncated")} />
      ) : null}
      <div className="r3-material-preview-layout">
        <section className="r3-material-tree" aria-label={L("r3.projects.materials.previewTree")}>
          {entries.length ? entries.map((entry) => (
            <button
              type="button"
              key={entry.path}
              className={`r3-material-tree-row ${entry.kind === "directory" ? "is-directory" : ""} ${selectedPath === entry.path ? "is-selected" : ""}`}
              style={{ paddingLeft: `${10 + Math.min(entry.depth - 1, 8) * 16}px` }}
              disabled={entry.kind === "directory"}
              onClick={() => entry.kind === "file" && setSelectedPath(entry.path)}
            >
              {entry.kind === "directory" ? <FolderOutlined /> : <FileOutlined />}
              <span>{entry.path}</span>
              {entry.kind === "file" ? <small>{formatRuntimeV3Bytes(entry.size_bytes)}</small> : null}
            </button>
          )) : !previewQuery.isLoading && !previewQuery.isError ? (
            <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r3.projects.materials.previewEmpty")} />
          ) : null}
        </section>
        <section className="r3-material-file-preview">
          {!selectedPath ? <Text type="secondary">{L("r3.projects.materials.previewSelectFile")}</Text> : null}
          {fileQuery.isLoading ? <Spin /> : null}
          {fileQuery.isError ? <Alert type="error" showIcon title={userFacingErrorMessage(fileQuery.error, L)} /> : null}
          {filePreview ? (
            <>
              <div className="r3-material-file-preview-head">
                <strong>{filePreview.path}</strong>
                <Tag>{formatRuntimeV3Bytes(filePreview.size_bytes)}</Tag>
              </div>
              {filePreview.previewable ? (
                <>
                  <pre>{filePreview.text}</pre>
                  {filePreview.truncated ? <Text type="secondary">{L("r3.projects.materials.previewTruncated")}</Text> : null}
                </>
              ) : (
                <Alert type="info" showIcon title={L("r3.projects.materials.previewNotText", { reason: filePreview.reason })} />
              )}
            </>
          ) : null}
        </section>
      </div>
    </Drawer>
  );
}
