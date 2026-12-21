import { CloudUploadOutlined } from "@ant-design/icons";
import { Alert, Button } from "antd";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import type { RuntimeV3PackageInstallResponse } from "../../types/runtime-v3";

export function ProfessionalPackageUpload({
  projectId,
  packageName,
  onInstalled,
}: {
  projectId: string;
  packageName: string;
  onInstalled: (packageName: string) => void;
}) {
  const { L } = useI18n();
  const [packageFile, setPackageFile] = useState<File | null>(null);
  const upload = useMutation({
    mutationFn: async () => {
      const normalizedName = packageName.trim();
      if (!normalizedName) throw new Error(L("runtimeV3.composer.packageNameRequired"));
      if (!packageFile) throw new Error(L("runtimeV3.composer.packageFileRequired"));
      const body = new FormData();
      body.append("package_name", normalizedName);
      body.append("file", packageFile);
      return api.uploadRuntimeV3TaskPackage(
        projectId,
        body,
      ) as Promise<RuntimeV3PackageInstallResponse>;
    },
    onSuccess: (installed) => {
      onInstalled(installed.package_name);
      setPackageFile(null);
    },
  });

  return (
    <div className="r3-package-uploader">
      <div className="runtime-v3-package-upload">
        <label className="runtime-v3-file-picker">
          <CloudUploadOutlined />
          <span>{packageFile ? packageFile.name : L("runtimeV3.composer.noArchive")}</span>
          <input
            key={packageFile ? packageFile.name : "no-package-file"}
            type="file"
            accept=".zip,.tar,.tar.gz,.tgz,application/zip,application/gzip,application/x-tar"
            onChange={(event) => setPackageFile(event.target.files?.[0] || null)}
          />
        </label>
        <Button
          loading={upload.isPending}
          disabled={!packageFile}
          onClick={() => upload.mutate()}
        >
          {L("runtimeV3.composer.uploadPackage")}
        </Button>
      </div>
      {upload.isError ? (
        <Alert
          type="error"
          showIcon
          message={L("runtimeV3.composer.packageUploadFailed")}
          description={userFacingErrorMessage(upload.error, L)}
          className="r3-form-alert"
        />
      ) : null}
      {upload.data ? (
        <Alert
          type="success"
          showIcon
          message={L("runtimeV3.composer.packageInstalled", { name: upload.data.package_name })}
          description={L("runtimeV3.composer.packageSummary", {
            files: upload.data.file_count,
            hash: upload.data.sha256.slice(0, 16),
          })}
          className="r3-form-alert"
        />
      ) : null}
    </div>
  );
}
