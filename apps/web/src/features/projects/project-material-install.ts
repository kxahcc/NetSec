import { api } from "../../api";
import type {
  PendingProjectFile,
  PendingProjectGitRepository,
} from "./project-form-types";
import { encodeGitCredential } from "./git-credential";

export interface MaterialInstallFailure {
  name: string;
  kind: "upload" | "git";
  error: unknown;
  retry: () => Promise<void>;
}

export async function installPendingProjectMaterials({
  projectId,
  files,
  repositories,
  onProgress,
}: {
  projectId: string;
  files: PendingProjectFile[];
  repositories: PendingProjectGitRepository[];
  onProgress?: (current: number, total: number, label: string) => void;
}): Promise<{ succeeded: number; failures: MaterialInstallFailure[] }> {
  const total = files.length + repositories.length;
  let completed = 0;
  let succeeded = 0;
  const failures: MaterialInstallFailure[] = [];

  const installFile = async (item: PendingProjectFile) => {
    const form = new FormData();
    form.append("file", item.file, item.file.name);
    form.append("display_name", item.file.name);
    await api.uploadProjectMaterial(projectId, form);
  };

  const installRepository = async (repository: PendingProjectGitRepository) => {
    let storedCredentialRef = "";
    try {
      if (repository.credential_ref && repository.credential_secret) {
        const kind = repository.credential_kind || "https_token";
        await api.upsertSecret(
          repository.credential_ref,
          encodeGitCredential({
            kind,
            username: repository.credential_username || "",
            secret: repository.credential_secret,
          }),
        );
        storedCredentialRef = repository.credential_ref;
      }
      await api.importProjectGitMaterial(projectId, {
        repository_url: repository.repository_url,
        ref: repository.ref,
        name: repository.name,
        ...(repository.credential_ref
          ? {
              credential_ref: repository.credential_ref,
              credential_kind: repository.credential_kind || "https_token",
            }
          : {}),
      });
    } catch (error) {
      if (storedCredentialRef) {
        try {
          await api.deleteSecret(storedCredentialRef);
        } catch {
          // The material failure remains primary and the orphan key is visible
          // in Settings for explicit removal.
        }
      }
      throw error;
    }
  };

  for (const item of files) {
    onProgress?.(completed + 1, total, item.file.name);
    try {
      await installFile(item);
      succeeded += 1;
    } catch (error) {
      failures.push({
        name: item.file.name,
        kind: "upload",
        error,
        retry: () => installFile(item),
      });
    }
    completed += 1;
  }
  for (const repository of repositories) {
    const name = repository.name || repository.repository_url;
    onProgress?.(completed + 1, total, name);
    try {
      await installRepository(repository);
      succeeded += 1;
    } catch (error) {
      failures.push({
        name,
        kind: "git",
        error,
        retry: () => installRepository(repository),
      });
    }
    completed += 1;
  }
  return { succeeded, failures };
}
