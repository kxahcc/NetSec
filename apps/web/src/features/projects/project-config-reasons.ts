const BUILTIN_REASON_KEYS: Record<string, string> = {
  "project configuration initialized": "r3.projects.reason.initialized",
  "project created": "r3.projects.reason.created",
  "assessment focus updated": "r3.projects.reason.assessmentFocusUpdated",
  "assessment focus updated from project overview": "r3.projects.reason.assessmentFocusUpdated",
  "assessment focus updated from project management": "r3.projects.reason.assessmentFocusUpdated",
  "project authorization updated": "r3.projects.reason.authorizationUpdated",
  "project authorization updated from project management": "r3.projects.reason.authorizationUpdated",
  "project resource policy update": "r3.projects.reason.resourcePolicyUpdated",
  "project resource policy updated": "r3.projects.reason.resourcePolicyUpdated",
  "project resource policy updated from project management": "r3.projects.reason.resourcePolicyUpdated",
  "scope expanded": "r3.projects.reason.scopeExpanded",
  "project scope expanded": "r3.projects.reason.scopeExpanded",
  "project updated": "r3.projects.reason.updated",
};

export function configReasonLabel(L: (key: string) => string, reason: string): string {
  const key = BUILTIN_REASON_KEYS[reason.trim().toLowerCase()];
  return key ? L(key) : reason;
}
