/**
 * Who wrote an artifact.
 *
 * The evidence panel's "produced by" column ran every value through the *tool* name table.
 * That is right for artifacts a tool wrote -- the value is that tool's id -- but the
 * platform writes two kinds of artifact itself, and it names them with its own ids
 * (`host_recovery` for the checkpoints a run leaves, `host_report` for the report fragment).
 * Those are not tools, so the tool table had no name for them and the cell fell through to
 * the spaced-out id: a Chinese console read "host recovery".
 *
 * The platform's own producers are declared here; anything else is still a tool id and is
 * named by the tool table, which is the one place tool names live.
 */

import { toolLabel } from "./tool-labels";

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

const PRODUCER_LABELS: Record<string, string> = {
  host_recovery: "hostEvidence.producer.hostRecovery",
  host_report: "hostEvidence.producer.hostReport",
};

export function producerLabel(value: string | null | undefined, L: Localizer): string {
  const key = String(value || "").trim().toLowerCase();
  if (!key) return "";
  const labelKey = PRODUCER_LABELS[key];
  if (labelKey) return L(labelKey);
  return toolLabel(key, L);
}
