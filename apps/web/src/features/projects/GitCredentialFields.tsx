import { Input, Select, Typography } from "antd";

import { useI18n } from "../../i18n";
import type { GitCredentialInput } from "./git-credential";

const { TextArea } = Input;
const { Text } = Typography;

export function GitCredentialFields({
  value,
  onChange,
}: {
  value: GitCredentialInput;
  onChange: (value: GitCredentialInput) => void;
}) {
  const { L } = useI18n();
  return (
    <div className="r3-git-credential-fields">
      <label>
        <span>{L("r3.projects.materials.gitCredentialKind")}</span>
        <Select
          value={value.kind}
          options={[
            { value: "none", label: L("r3.projects.materials.gitCredentialNone") },
            { value: "https_token", label: L("r3.projects.materials.gitCredentialHttps") },
            { value: "ssh_key", label: L("r3.projects.materials.gitCredentialSsh") },
          ]}
          onChange={(kind) => onChange({ ...value, kind, secret: "", passphrase: "" })}
        />
      </label>
      {value.kind === "https_token" ? (
        <>
          <label>
            <span>{L("r3.projects.materials.gitCredentialUsername")}</span>
            <Input
              value={value.username}
              placeholder="x-access-token"
              autoComplete="off"
              onChange={(event) => onChange({ ...value, username: event.target.value })}
            />
          </label>
          <label>
            <span>{L("r3.projects.materials.gitCredentialToken")}</span>
            <Input.Password
              value={value.secret}
              autoComplete="new-password"
              onChange={(event) => onChange({ ...value, secret: event.target.value })}
            />
          </label>
        </>
      ) : null}
      {value.kind === "ssh_key" ? (
        <>
          <label>
            <span>{L("r3.projects.materials.gitCredentialPrivateKey")}</span>
            <TextArea
              rows={4}
              value={value.secret}
              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
              onChange={(event) => onChange({ ...value, secret: event.target.value })}
            />
          </label>
          <label>
            <span>{L("r3.projects.materials.gitCredentialPassphrase")}</span>
            <Input.Password
              value={value.passphrase || ""}
              autoComplete="new-password"
              onChange={(event) => onChange({ ...value, passphrase: event.target.value })}
            />
          </label>
        </>
      ) : null}
      <Text type="secondary">{L("r3.projects.materials.gitCredentialHint")}</Text>
    </div>
  );
}
