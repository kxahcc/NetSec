import { useEffect } from "react";

import { Alert, Col, Form, Input, InputNumber, Row } from "antd";

import type {
  RuntimeV3AdapterTargetLifecycle,
  RuntimeV3AdapterTargetMode,
} from "../../types/runtime-v3";

export interface ProfessionalTargetAdapter {
  targetMode?: RuntimeV3AdapterTargetMode;
  targetLifecycle?: RuntimeV3AdapterTargetLifecycle;
  target?: string;
}

export function ProfessionalExecutionTargetFields({
  adapter,
  maxStepsLabel,
  maxStepsLimit,
  targetLabel,
  workspaceOnlyMessage,
  ephemeralMessage,
}: {
  adapter: ProfessionalTargetAdapter | null;
  maxStepsLabel: string;
  maxStepsLimit: number;
  targetLabel: string;
  workspaceOnlyMessage: string;
  ephemeralMessage: string;
}) {
  const form = Form.useFormInstance();
  const mode = adapter?.targetMode || "dynamic";
  const ephemeral = adapter?.targetLifecycle === "ephemeral";
  const showTarget = mode !== "none" && !ephemeral;
  useEffect(() => {
    if ((mode === "none" || ephemeral) && String(form.getFieldValue("target") || "").trim()) {
      form.setFieldValue("target", "");
    }
  }, [ephemeral, form, mode]);
  return (
    <>
      <Row gutter={16}>
        <Col xs={24} lg={showTarget ? 8 : 24}>
          <Form.Item name="max_steps" label={maxStepsLabel}>
            <InputNumber min={1} max={maxStepsLimit} style={{ width: "100%" }} />
          </Form.Item>
        </Col>
        {mode === "fixed" && !ephemeral ? (
          <Col xs={24} lg={16}>
            <Form.Item label={targetLabel}>
              <Input value={adapter?.target || ""} readOnly aria-label={targetLabel} />
            </Form.Item>
          </Col>
        ) : mode === "dynamic" && !ephemeral ? (
          <Col xs={24} lg={16}>
            <Form.Item name="target" label={targetLabel}>
              <Input placeholder={targetLabel} />
            </Form.Item>
          </Col>
        ) : null}
      </Row>
      {mode === "none" ? (
        <Alert type="info" showIcon message={workspaceOnlyMessage} className="r3-form-alert" />
      ) : ephemeral ? (
        <Alert type="info" showIcon message={ephemeralMessage} className="r3-form-alert" />
      ) : null}
    </>
  );
}
