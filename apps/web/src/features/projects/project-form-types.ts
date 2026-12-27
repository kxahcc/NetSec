import type { ScopeQuotas } from "../../types/system";
import type {
  ProductMemoryPolicy,
  ProductModelPolicy,
} from "../../types/product-v3";

export interface PendingProjectFile {
  id: string;
  file: File;
}

export interface PendingProjectGitRepository {
  repository_url: string;
  ref: string;
  name: string;
  credential_kind?: "https_token" | "ssh_key";
  credential_ref?: string;
  credential_username?: string;
  credential_secret?: string;
}

export interface ProjectFormSubmission {
  title: string;
  targets: string[];
  newTargets: string[];
  projectId: string;
  riskMode: string;
  defaultTargetContext: "lab" | "live" | "competition";
  defaultContinuityMode: "single_run" | "sustained";
  defaultEnvironmentProfile: string;
  objectives: string;
  roeNotes: string;
  quotas: ScopeQuotas;
  modelPolicy: ProductModelPolicy;
  memoryPolicy: ProductMemoryPolicy;
  pendingFiles: PendingProjectFile[];
  pendingGitRepositories: PendingProjectGitRepository[];
}
