export type GitCredentialKind = "none" | "https_token" | "ssh_key";

export interface GitCredentialInput {
  kind: GitCredentialKind;
  username: string;
  secret: string;
  passphrase?: string;
}

export function newGitCredentialRef(): string {
  const random = typeof crypto !== "undefined" && "randomUUID" in crypto
    ? crypto.randomUUID()
    : `${Date.now()}-${Math.random()}`;
  return `GIT_CREDENTIAL_${random}`
    .toUpperCase()
    .replace(/[^A-Z0-9_]/g, "")
    .slice(0, 80);
}

export function encodeGitCredential(
  input: GitCredentialInput,
): string {
  if (input.kind === "https_token") {
    return JSON.stringify({
      username: input.username.trim() || "x-access-token",
      password: input.secret,
    });
  }
  if (input.kind === "ssh_key") {
    return JSON.stringify({
      private_key: input.secret,
      ...(input.passphrase ? { passphrase: input.passphrase } : {}),
    });
  }
  return "";
}
