import { Alert, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";

import { useI18n } from "../i18n";
import { productApi } from "../product/product-api";
import { productQueryKeys } from "../product/product-query-keys";

const { Text } = Typography;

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
  if (!admission.can_start) {
    return (
      <Alert
        className="r4-admission-alert"
        type="warning"
        showIcon
        message={L("r4.overview.admissionBlocked", { scope })}
        description={L("r4.workItem.capacityBlocked")}
      />
    );
  }
  if (compact) return null;
  return (
    <div className="r4-admission-block">
      <div>
        <strong>{L("r4.overview.admissionTitle")}</strong>
        <Text type="secondary">
          {L("r4.overview.admissionActive", {
            global: admission.active_global,
            globalLimit: admission.limits.max_active_runs_global,
            project: admission.active_project,
            projectLimit: admission.limits.max_active_runs_per_project,
          })}
        </Text>
      </div>
      <Tag color="green">{L("r4.overview.admissionAllows")}</Tag>
    </div>
  );
}
