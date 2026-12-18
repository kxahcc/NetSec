/**
 * How a project is named in the console.
 *
 * Four pages used to carry their own copy of this, which is how the same project can end up
 * spelled two ways in one session. A project shows the title the operator gave it, and falls
 * back to its target when it has none -- never to the raw engagement id unless there is
 * nothing else to show.
 */

export type ProjectNameSource = {
  engagement_id: string;
  scope_snapshot?: { allowed_roots?: string[] | null; title?: string | null } | null;
};

export function projectDisplayTitle(engagement: ProjectNameSource): string {
  const title = engagement.scope_snapshot?.title?.trim();
  if (title) return title;
  return `Proj \u00b7 ${projectTargetLabel(engagement)}`;
}

export function projectTargetLabel(engagement: ProjectNameSource): string {
  const roots = engagement.scope_snapshot?.allowed_roots || [];
  return roots.length
    ? String(roots[0]).replace(/^https?:\/\//, "").replace(/\/$/, "")
    : engagement.engagement_id;
}

export function projectOptionLabel(engagement: ProjectNameSource): string {
  const title = projectDisplayTitle(engagement);
  const target = projectTargetLabel(engagement);
  return title.startsWith("Proj \u00b7 ") ? title : `${title} \u00b7 ${target}`;
}
