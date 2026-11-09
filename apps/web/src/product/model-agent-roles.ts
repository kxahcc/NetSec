import type { ModelAgentRole } from "../types/system";

export const MODEL_AGENT_ROLES: ModelAgentRole[] = [
  "supervisor",
  "web_asset_intelligence",
  "host_pentest",
  "knowledge",
  "skill_distiller",
  "skill_reviewer",
  "evidence_judge",
  "report_writer",
];

export const MODEL_AGENT_ROLE_LABELS: Record<ModelAgentRole, string> = {
  supervisor: "Supervisor",
  web_asset_intelligence: "Web Asset Agent",
  host_pentest: "Host Pentest Agent",
  knowledge: "Knowledge",
  skill_distiller: "Skill Distiller",
  skill_reviewer: "Skill Reviewer",
  evidence_judge: "Evidence Judge",
  report_writer: "Report Writer",
};
