import type {
  OperatorEnvironmentProfile,
  OperatorEnvironmentProfilePayload,
} from "../../types";


export function environmentProfilePayload(
  profile: OperatorEnvironmentProfile,
): OperatorEnvironmentProfilePayload {
  return {
    title: profile.title || "",
    description: profile.description || "",
    kind: profile.kind,
    environment_id: profile.environment_id,
    workspace: profile.workspace || "",
    network_policy: profile.network_policy || "",
    filesystem_policy: profile.filesystem_policy || "",
    supports_shell: profile.supports_shell,
    supports_browser: profile.supports_browser,
    supports_binary_execution: profile.supports_binary_execution,
    supports_long_running_process: profile.supports_long_running_process,
    supports_persistent_workspace: profile.supports_persistent_workspace,
    allowed_packs: [...(profile.allowed_packs || [])],
    available_providers: [...(profile.available_providers || [])],
    limits: { ...(profile.limits || {}) },
  };
}


export function withAllowedPack(
  profile: OperatorEnvironmentProfile,
  packId: string,
): OperatorEnvironmentProfilePayload {
  const payload = environmentProfilePayload(profile);
  payload.allowed_packs = [...new Set([...payload.allowed_packs, packId])];
  return payload;
}
