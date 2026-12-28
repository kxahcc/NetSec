import { CloudUploadOutlined, DeleteOutlined, GithubOutlined, PlusOutlined } from "@ant-design/icons";
import { Alert, Button, Empty, Input, Space, Tag, Typography, Upload } from "antd";
import { useEffect, useRef, useState } from "react";

import { formatRuntimeV3Bytes } from "../../components/runtime-v3-format";
import { useI18n } from "../../i18n";
import { GitCredentialFields } from "./GitCredentialFields";
import { newGitCredentialRef, type GitCredentialInput } from "./git-credential";
import type {
  PendingProjectFile,
  PendingProjectGitRepository,
} from "./project-form-types";

const { Text } = Typography;

export function ProjectMaterialIntake({
  files,
  repositories,
  onFilesChange,
  onRepositoriesChange,
}: {
  files: PendingProjectFile[];
  repositories: PendingProjectGitRepository[];
  onFilesChange: (value: PendingProjectFile[]) => void;
  onRepositoriesChange: (value: PendingProjectGitRepository[]) => void;
}) {
  const { L } = useI18n();
  const [repositoryUrl, setRepositoryUrl] = useState("");
  const [repositoryRef, setRepositoryRef] = useState("");
  const [repositoryName, setRepositoryName] = useState("");
  const [repositoryError, setRepositoryError] = useState("");
  const [credential, setCredential] = useState<GitCredentialInput>({
    kind: "none",
    username: "",
    secret: "",
  });
  const filesRef = useRef(files);
  useEffect(() => {
    filesRef.current = files;
  }, [files]);
  const commitFiles = (next: PendingProjectFile[]) => {
    filesRef.current = next;
    onFilesChange(next);
  };
  const totalBytes = files.reduce((sum, item) => sum + item.file.size, 0);
  const archiveCount = files.filter((item) => (
    /\.(zip|tar|tgz|tar\.gz)$/i.test(item.file.name)
  )).length;

  const addFile = (file: File) => {
    const id = `${file.name}-${file.size}-${file.lastModified}`;
    if (filesRef.current.some((item) => item.id === id)) return;
    commitFiles([...filesRef.current, { id, file }]);
  };

  const addRepository = () => {
    const url = repositoryUrl.trim();
    if (!url) {
      setRepositoryError(L("r3.projects.materials.gitUrlRequired"));
      return;
    }
    if (/^https?:\/\/[^/]*:[^/]*@/i.test(url)) {
      setRepositoryError(L("r3.projects.materials.gitEmbeddedCredential"));
      return;
    }
    if (credential.kind !== "none" && !credential.secret.trim()) {
      setRepositoryError(L("r3.projects.materials.gitCredentialRequired"));
      return;
    }
    const duplicate = repositories.some((item) => (
      item.repository_url === url && item.ref === repositoryRef.trim()
    ));
    if (duplicate) {
      setRepositoryError(L("r3.projects.materials.gitDuplicate"));
      return;
    }
    onRepositoriesChange([
      ...repositories,
      {
        repository_url: url,
        ref: repositoryRef.trim(),
        name: repositoryName.trim(),
        ...(credential.kind !== "none"
          ? {
              credential_kind: credential.kind,
              credential_ref: newGitCredentialRef(),
              credential_username: credential.username.trim(),
              credential_secret: credential.secret,
            }
          : {}),
      },
    ]);
    setRepositoryUrl("");
    setRepositoryRef("");
    setRepositoryName("");
    setCredential({ kind: "none", username: "", secret: "" });
    setRepositoryError("");
  };

  return (
    <div className="r3-project-material-intake">
      <Upload.Dragger
        multiple
        showUploadList={false}
        beforeUpload={(file) => {
          addFile(file as File);
          return Upload.LIST_IGNORE;
        }}
        className="r3-project-material-dragger"
      >
        <p className="ant-upload-drag-icon"><CloudUploadOutlined /></p>
        <p className="ant-upload-text">{L("r3.projects.materials.dropTitle")}</p>
        <p className="ant-upload-hint">{L("r3.projects.materials.dropHint")}</p>
      </Upload.Dragger>

      <div className="r3-material-intake-summary">
        <span>{L("r3.projects.materials.pendingFiles", { count: files.length })}</span>
        <span>{formatRuntimeV3Bytes(totalBytes)}</span>
        <span>{L("r3.projects.materials.pendingArchives", { count: archiveCount })}</span>
      </div>

      {files.length ? (
        <div className="r3-material-intake-list">
          {files.map((item) => (
            <div className="r3-material-intake-row" key={item.id}>
              <div>
                <strong>{item.file.name}</strong>
                <Text type="secondary">{formatRuntimeV3Bytes(item.file.size)}</Text>
              </div>
              <Space size={4}>
                {/\.(zip|tar|tgz|tar\.gz)$/i.test(item.file.name)
                  ? <Tag color="purple">{L("r3.projects.materials.archiveLabel")}</Tag>
                  : <Tag>{L("r3.projects.materials.fileLabel")}</Tag>}
                <Button
                  type="text"
                  danger
                  icon={<DeleteOutlined />}
                  aria-label={L("r3.common.remove")}
                  onClick={() => commitFiles(filesRef.current.filter((entry) => entry.id !== item.id))}
                />
              </Space>
            </div>
          ))}
        </div>
      ) : null}

      <div className="r3-material-git-intake">
        <div className="r3-material-intake-subhead">
          <Space><GithubOutlined /><strong>{L("r3.projects.materials.gitImport")}</strong></Space>
          <Text type="secondary">{L("r3.projects.materials.gitAuthBoundary")}</Text>
        </div>
        <div className="r3-material-git-fields">
          <Input
            aria-label={L("r3.projects.materials.gitUrl")}
            value={repositoryUrl}
            placeholder="https://github.com/owner/repository.git"
            onChange={(event) => setRepositoryUrl(event.target.value)}
          />
          <Input
            aria-label={L("r3.projects.materials.gitRef")}
            value={repositoryRef}
            placeholder={L("r3.projects.materials.gitRefPlaceholder")}
            onChange={(event) => setRepositoryRef(event.target.value)}
          />
          <Input
            aria-label={L("r3.projects.materials.gitName")}
            value={repositoryName}
            placeholder={L("r3.projects.materials.gitNamePlaceholder")}
            onChange={(event) => setRepositoryName(event.target.value)}
          />
          <Button icon={<PlusOutlined />} onClick={addRepository}>
            {L("r3.projects.materials.gitQueue")}
          </Button>
        </div>
        {repositoryError ? <Alert type="error" showIcon title={repositoryError} /> : null}
        <GitCredentialFields value={credential} onChange={setCredential} />
        {repositories.length ? (
          <div className="r3-material-intake-list">
            {repositories.map((item, index) => (
              <div className="r3-material-intake-row" key={`${item.repository_url}-${item.ref}`}>
                <div>
                  <strong>{item.name || item.repository_url.split("/").pop() || item.repository_url}</strong>
                  <Text type="secondary">{item.repository_url}{item.ref ? ` @ ${item.ref}` : ""}</Text>
                  {item.credential_kind ? <Tag color="blue">{L("r3.projects.materials.gitCredentialBoundary")}</Tag> : null}
                </div>
                <Button
                  type="text"
                  danger
                  icon={<DeleteOutlined />}
                  aria-label={L("r3.common.remove")}
                  onClick={() => onRepositoriesChange(repositories.filter((_entry, entryIndex) => entryIndex !== index))}
                />
              </div>
            ))}
          </div>
        ) : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r3.projects.materials.gitQueueEmpty")} />}
      </div>
      <Text type="secondary">{L("r3.projects.materials.createHint")}</Text>
    </div>
  );
}
