import { CheckCircleOutlined, ExperimentOutlined, MinusCircleOutlined, WarningOutlined } from "@ant-design/icons";
import { Alert, Button, Space, Tag, Tooltip } from "antd";
import { useMutation } from "@tanstack/react-query";
import { useEffect } from "react";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import type { RuntimeV3AdapterPreflightResponse } from "../../types/runtime-v3";

export function ProfessionalAdapterPreflight({
  projectId,
  adapterId,
}: {
  projectId: string;
  adapterId: string;
}) {
  const { L } = useI18n();
  const preflight = useMutation({
    mutationFn: (targetAdapterId: string) =>
      api.preflightRuntimeV3Adapter(
        projectId,
        targetAdapterId,
      ) as Promise<RuntimeV3AdapterPreflightResponse>,
  });
  const resetPreflight = preflight.reset;

  useEffect(() => {
    resetPreflight();
  }, [adapterId, projectId, resetPreflight]);

  if (!adapterId) return null;

  return (
    <div className="r3-form-actions">
      <Button
        icon={<ExperimentOutlined />}
        loading={preflight.isPending}
        onClick={() => preflight.mutate(adapterId)}
      >
        {L("runtimeV3.preflight.action")}
      </Button>
      {preflight.isError ? (
        <Alert
          type="error"
          showIcon
          message={L("runtimeV3.preflight.actionFailed")}
          description={userFacingErrorMessage(preflight.error, L)}
          className="r3-form-alert"
        />
      ) : null}
      {preflight.data ? (
        <Alert
          type={preflight.data.passed ? "success" : "error"}
          showIcon
          message={
            preflight.data.passed
              ? L("runtimeV3.preflight.ready")
              : L("runtimeV3.preflight.notReady")
          }
          description={
            <Space size={[6, 6]} wrap>
              {preflight.data.checks.map((check) => (
                <Tooltip key={check.name} title={check.message}>
                  <Tag
                    icon={
                      check.status === "passed"
                        ? <CheckCircleOutlined />
                        : check.status === "failed"
                          ? <WarningOutlined />
                          : <MinusCircleOutlined />
                    }
                    color={check.status === "passed" ? "success" : check.status === "failed" ? "error" : "default"}
                  >
                    {L(`runtimeV3.preflight.check.${check.name}`)} · {L(`runtimeV3.preflight.status.${check.status}`)}
                  </Tag>
                </Tooltip>
              ))}
            </Space>
          }
          className="r3-form-alert"
        />
      ) : null}
    </div>
  );
}
