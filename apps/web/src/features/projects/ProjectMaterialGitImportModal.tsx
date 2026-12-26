import { Alert, Input, Modal } from "antd";
import { useState } from "react";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import type { ProjectMaterialRecord } from "../../types/product-v3";
import { GitCredentialFields } from "./GitCredentialFields";
import {
  encodeGitCredential,
  newGitCredentialRef,
  type GitCredentialInput,
} from "./git-credential";

const EMPTY_CREDENTIAL: GitCredentialInput = {
  kind: "none",
  username: "",
  secret: "",
};

export function ProjectMaterialGitImportModal({
  open,
  onImport,
  onCancel,
  onImported,
}: {
  open: boolean;
  onImport: (payload: {
    repository_url: string;
    ref: string;
    name: string;
    credential_ref?: string;
    credential_kind?: "https_token" | "ssh_key";
  }) => Promise<ProjectMaterialRecord>;
  onCancel: () => void;
  onImported: (record: ProjectMaterialRecord) => void | Promise<void>;
}) {
  const { L } = useI18n();
  const [repositoryUrl, setRepositoryUrl] = useState("");
  const [repositoryRef, setRepositoryRef] = useState("");
  const [repositoryName, setRepositoryName] = useState("");
  const [credential, setCredential] = useState<GitCredentialInput>(EMPTY_CREDENTIAL);
  const [credentialRef, setCredentialRef] = useState("");
  const [storedCredentialRef, setStoredCredentialRef] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const reset = () => {
    setRepositoryUrl("");
    setRepositoryRef("");
    setRepositoryName("");
    setCredential(EMPTY_CREDENTIAL);
    setCredentialRef("");
    setStoredCredentialRef("");
    setError("");
  };

  const cancel = async () => {
    if (storedCredentialRef) {
      try {
        await api.deleteSecret(storedCredentialRef);
      } catch {
        // An orphan secret stays visible in Settings and never enters this project.
      }
    }
    reset();
    onCancel();
  };

  const submit = async () => {
    const url = repositoryUrl.trim();
    if (!url) {
      setError(L("r3.projects.materials.gitUrlRequired"));
      return;
    }
    if (/^https?:\/\/[^/]*:[^/]*@/i.test(url)) {
      setError(L("r3.projects.materials.gitEmbeddedCredential"));
      return;
    }
    if (credential.kind !== "none" && !credential.secret.trim()) {
      setError(L("r3.projects.materials.gitCredentialRequired"));
      return;
    }
    setSubmitting(true);
    setError("");
    let activeRef = credentialRef;
    try {
      if (credential.kind !== "none") {
        activeRef = activeRef || newGitCredentialRef();
        setCredentialRef(activeRef);
        await api.upsertSecret(
          activeRef,
          encodeGitCredential(credential),
        );
        setStoredCredentialRef(activeRef);
      }
      const record = await onImport({
        repository_url: url,
        ref: repositoryRef.trim(),
        name: repositoryName.trim(),
        ...(credential.kind !== "none"
          ? {
              credential_ref: activeRef,
              credential_kind: credential.kind,
            }
          : {}),
      });
      await onImported(record);
      reset();
    } catch (caught) {
      setError(userFacingErrorMessage(caught, L));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open={open}
      title={L("r3.projects.materials.gitImport")}
      okText={L("r3.projects.materials.gitSubmit")}
      cancelText={L("r3.common.cancel")}
      confirmLoading={submitting}
      onOk={() => void submit()}
      onCancel={() => void cancel()}
      destroyOnHidden
    >
      <div className="r3-material-git-form">
        <label>
          <span>{L("r3.projects.materials.gitUrl")}</span>
          <Input
            value={repositoryUrl}
            placeholder="https://github.com/owner/repository.git"
            onChange={(event) => setRepositoryUrl(event.target.value)}
          />
        </label>
        <label>
          <span>{L("r3.projects.materials.gitRef")}</span>
          <Input
            value={repositoryRef}
            placeholder="main"
            onChange={(event) => setRepositoryRef(event.target.value)}
          />
        </label>
        <label>
          <span>{L("r3.projects.materials.gitName")}</span>
          <Input
            value={repositoryName}
            onChange={(event) => setRepositoryName(event.target.value)}
          />
        </label>
        <GitCredentialFields value={credential} onChange={setCredential} />
        {error ? <Alert type="error" showIcon title={error} /> : null}
      </div>
    </Modal>
  );
}
