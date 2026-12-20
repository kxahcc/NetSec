import { Alert, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";

import { useI18n } from "../i18n";
import { productApi } from "../product/product-api";
import { productQueryKeys } from "../product/product-query-keys";

const { Text } = Typography;

function resourceValue(value: number, unit: string): string {
  const normalized = Number.isFinite(value) ? Math.max(0, value) : 0;
  const rounded = Number.isInteger(normalized)
    ? String(normalized)
    : normalized.toFixed(1).replace(/\.0$/, "");
  return unit ? `${rounded} ${unit}` : rounded;
}

function memoryGb(megabytes: number): number {
  return Math.max(0, megabytes) / 1024;
}

export function AssessmentAdmissionBanner({
  projectId,
  compact = false,
}: {
  projectId: string;
  compact?: boolean;
}) {
  const { L } = useI18n();
  const query = useQuery({
    queryKey: productQueryKeys.admission(projectId),
    queryFn: () => productApi.getProjectAdmission(projectId),
    enabled: Boolean(projectId),
    refetchInterval: 5000,
  });
  const admission = query.data;
  if (!projectId || !admission) return null;
  const scopeKey = `r4.admission.scope.${admission.blocked_scope}`;
  const localizedScope = L(scopeKey);
  const scope = localizedScope === scopeKey ? admission.blocked_scope : localizedScope;
  const resources = admission.resources;
  const headroom = admission.remaining_resources;
  if (!admission.can_start) {
    return (
      <Alert
        className="r4-admission-alert"
        type="warning"
        showIcon
        message={L("r4.overview.admissionBlocked", { scope })}
        description={resources?.available
          ? L("r4.overview.admissionHeadroom", {
            cpu: resourceValue(headroom.cpu_cores, ""),
            memory: resourceValue(memoryGb(headroom.memory_mb), "GB"),
            workspace: resourceValue(memoryGb(headroom.workspace_mb), "GB"),
          })
          : L("r4.workItem.capacityBlocked")}
      />
    );
  }
  if (compact) return null;
  return (
    <div className="r4-admission-block">
      <div className="r4-admission-copy">
        <strong>{L("r4.overview.admissionTitle")}</strong>
        <Text type="secondary">
          {L("r4.overview.admissionActive", {
            active: admission.active_global,
          })}
        </Text>
      </div>
      <Tag color={admission.resource_mode === "unavailable" ? "default" : "green"}>
        {admission.resource_mode === "unavailable"
          ? L("r4.overview.admissionUnavailable")
          : L("r4.overview.admissionAllows")}
      </Tag>
      {resources?.available ? (
        <div className="r4-admission-resource-grid">
          <div className="r4-admission-metric">
            <span>{L("r4.overview.admissionCpu")}</span>
            <strong>{resourceValue(headroom.cpu_cores, L("r4.unit.cores"))}</strong>
          </div>
          <div className="r4-admission-metric">
            <span>{L("r4.overview.admissionMemory")}</span>
            <strong>{resourceValue(memoryGb(headroom.memory_mb), "GB")}</strong>
          </div>
          <div className="r4-admission-metric">
            <span>{L("r4.overview.admissionWorkspace")}</span>
            <strong>{resourceValue(memoryGb(headroom.workspace_mb), "GB")}</strong>
          </div>
        </div>
      ) : null}
      <Text type="secondary" className="r4-admission-foot">
        {L("r4.overview.admissionReserved", {
          cpu: resourceValue(admission.reserved.cpu_cores, L("r4.unit.cores")),
          memory: resourceValue(memoryGb(admission.reserved.memory_mb), "GB"),
          workspace: resourceValue(memoryGb(admission.reserved.workspace_mb), "GB"),
        })}
      </Text>
    </div>
  );
}
