import { MinusCircleOutlined, PlusOutlined } from "@ant-design/icons";
import {
  Alert,
  App as AntApp,
  Button,
  Col,
  Drawer,
  Form,
  Input,
  InputNumber,
  Row,
  Select,
  Space,
  Switch,
} from "antd";
import { useEffect, useState } from "react";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import type {
  ExternalCliTool,
  OperatorEnvironmentProfile,
  OperatorExternalCliToolProbeResponse,
} from "../../types";
import { OperatorExternalCliProjectionFields } from "./OperatorExternalCliProjectionFields";
import {
  ARG_MODES,
  ARG_TYPES,
  EFFECT_TYPES,
  RISK_LEVELS,
  SCOPE_TYPES,
  blankToolForm,
  formToTool,
  toolToForm,
} from "./external-cli-form";


export function OperatorExternalCliToolDrawer({
  open,
  editing,
  profiles,
  saving,
  onClose,
  onSave,
}: {
  open: boolean;
  editing: ExternalCliTool | null;
  profiles: OperatorEnvironmentProfile[];
  saving: boolean;
  onClose: () => void;
  onSave: (tool: ExternalCliTool) => void;
}) {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const [form] = Form.useForm();
  const [probeEnvironment, setProbeEnvironment] = useState("");
  const [probing, setProbing] = useState(false);
  const [probeResult, setProbeResult] = useState<OperatorExternalCliToolProbeResponse | null>(null);
  const scope = Form.useWatch("scope_type", form);

  useEffect(() => {
    if (!open) return;
    form.resetFields();
    form.setFieldsValue(editing ? toolToForm(editing) : blankToolForm());
    setProbeEnvironment(profiles[0]?.profile_id || "");
    setProbeResult(null);
  }, [editing, form, open, profiles]);

  const runProbe = async () => {
    if (!probeEnvironment) {
      message.warning(L("operatorTools.cli.probe.needEnvironment"));
      return;
    }
    try {
      const values = await form.validateFields();
      setProbing(true);
      const response = await api.probeOperatorExternalCliTool({
        tool: formToTool(values),
        environment_profile: probeEnvironment,
      }) as OperatorExternalCliToolProbeResponse;
      setProbeResult(response);
    } catch (error) {
      if (!(error as { errorFields?: unknown }).errorFields) {
        message.error(`${L("operatorTools.cli.probe.failed")}: ${userFacingErrorMessage(error, L)}`);
      }
    } finally {
      setProbing(false);
    }
  };

  return (
    <Drawer
      open={open}
      width={760}
      title={editing ? L("operatorTools.cli.form.editTitle") : L("operatorTools.cli.form.newTitle")}
      destroyOnHidden
      onClose={onClose}
      extra={<Button type="primary" loading={saving} onClick={() => form.submit()}>{L("operatorTools.common.save")}</Button>}
    >
      <Form
        form={form}
        layout="vertical"
        onFinish={(values) => onSave(formToTool(values))}
      >
        <Row gutter={16}>
          <Col xs={24} md={14}>
            <Form.Item
              name="capability_id"
              label={L("operatorTools.cli.form.capabilityId")}
              extra={L("operatorTools.cli.form.capabilityIdHint")}
              rules={[{ required: true }]}
            >
              <Input disabled={Boolean(editing)} placeholder="external.organizer.scan" />
            </Form.Item>
          </Col>
          <Col xs={24} md={10}>
            <Form.Item name="pack_id" label={L("operatorTools.cli.form.packId")} rules={[{ required: true }]}>
              <Input placeholder="external-cli" />
            </Form.Item>
          </Col>
        </Row>
        <Row gutter={16}>
          <Col xs={24} md={12}><Form.Item name="title" label={L("operatorTools.cli.form.title")}><Input /></Form.Item></Col>
          <Col xs={24} md={12}><Form.Item name="domains" label={L("operatorTools.cli.form.domains")}><Select mode="tags" tokenSeparators={[",", " "]} /></Form.Item></Col>
        </Row>
        <Form.Item name="description" label={L("operatorTools.cli.form.description")} rules={[{ required: true }]}><Input.TextArea rows={2} /></Form.Item>
        <Form.Item
          name="command_text"
          label={L("operatorTools.cli.form.command")}
          extra={L("operatorTools.cli.form.commandHint")}
          rules={[{ required: true, validator: async (_, value) => {
            if (!String(value || "").split(/\r?\n/).some((line) => line.trim())) {
              throw new Error(L("operatorTools.cli.form.validationCommand"));
            }
          } }]}
        >
          <Input.TextArea rows={4} placeholder={"/opt/tools/organizer-scan\n--json"} />
        </Form.Item>
        <Row gutter={16}>
          <Col xs={24} md={8}><Form.Item name="effect_class" label={L("operatorTools.cli.form.effect")}><Select options={EFFECT_TYPES.map((value) => ({ value, label: L(`operatorTools.cli.effect.${value}`) }))} /></Form.Item></Col>
          <Col xs={24} md={8}><Form.Item name="scope_type" label={L("operatorTools.cli.form.scope")}><Select options={SCOPE_TYPES.map((value) => ({ value, label: L(`operatorTools.cli.scope.${value}`) }))} /></Form.Item></Col>
          <Col xs={24} md={8}><Form.Item name="risk" label={L("operatorTools.cli.form.risk")}><Select options={RISK_LEVELS.map((value) => ({ value, label: L(`operatorTools.cli.risk.${value}`) }))} /></Form.Item></Col>
        </Row>
        <Row gutter={16}>
          {scope !== "none" ? (
            <Col xs={24} md={8}><Form.Item name="target_argument" label={L("operatorTools.cli.form.targetArg")} extra={L("operatorTools.cli.form.targetArgHint")} rules={[{ required: true }]}><Input placeholder="target" /></Form.Item></Col>
          ) : null}
          <Col xs={24} md={8}><Form.Item name="output_mode" label={L("operatorTools.cli.form.outputMode")}><Select options={[{ value: "text", label: L("operatorTools.cli.output.text") }, { value: "json", label: L("operatorTools.cli.output.json") }]} /></Form.Item></Col>
          <Col xs={24} md={8}><Form.Item name="timeout_seconds" label={L("operatorTools.cli.form.timeout")} extra={L("operatorTools.cli.form.timeoutHint")}><InputNumber min={1} max={86400} style={{ width: "100%" }} /></Form.Item></Col>
        </Row>
        <Form.Item name="working_directory" label={L("operatorTools.cli.form.workingDirectory")} extra={L("operatorTools.cli.form.workingDirectoryHint")}>
          <Input placeholder="inputs/source" />
        </Form.Item>
        <Form.Item name="enabled" label={L("operatorTools.cli.form.enabled")} valuePropName="checked"><Switch /></Form.Item>
        <Form.Item label={L("operatorTools.cli.form.arguments")} extra={L("operatorTools.cli.form.argumentsHint")}>
          <Form.List name="arguments">
            {(fields, { add, remove }) => (
              <Space orientation="vertical" size="small" style={{ width: "100%" }}>
                {fields.map((field) => (
                  <div key={field.key} className="operator-argument-row">
                    <Row gutter={8} align="top">
                      <Col xs={12} md={5}><Form.Item name={[field.name, "name"]} label={L("operatorTools.cli.form.argName")} rules={[{ required: true, message: L("operatorTools.cli.form.validationArgs") }]}><Input /></Form.Item></Col>
                      <Col xs={12} md={5}><Form.Item name={[field.name, "flag"]} label={L("operatorTools.cli.form.argFlag")} rules={[{ required: true, message: L("operatorTools.cli.form.validationArgs") }]}><Input placeholder="--target" /></Form.Item></Col>
                      <Col xs={12} md={4}><Form.Item name={[field.name, "type"]} label={L("operatorTools.cli.form.argType")}><Select options={ARG_TYPES.map((value) => ({ value, label: value }))} onChange={(value) => form.setFieldValue(["arguments", field.name, "mode"], value === "boolean" ? "switch" : value === "array" ? "repeat" : value === "object" ? "json" : "value")} /></Form.Item></Col>
                      <Col xs={12} md={4}><Form.Item name={[field.name, "mode"]} label={L("operatorTools.cli.form.argMode")}><Select options={ARG_MODES.map((value) => ({ value, label: L(`operatorTools.cli.mode.${value}`) }))} /></Form.Item></Col>
                      <Col xs={12} md={4}><Form.Item name={[field.name, "required"]} label={L("operatorTools.cli.form.argRequired")} valuePropName="checked"><Switch /></Form.Item></Col>
                      <Col xs={12} md={2}><Button danger type="text" aria-label={L("operatorTools.cli.form.removeArgument")} icon={<MinusCircleOutlined />} onClick={() => remove(field.name)} /></Col>
                    </Row>
                    <Row gutter={8}>
                      <Col xs={24} md={10}><Form.Item name={[field.name, "description"]} label={L("operatorTools.cli.form.argDescription")}><Input /></Form.Item></Col>
                      <Col xs={24} md={6}><Form.Item name={[field.name, "enum_text"]} label={L("operatorTools.cli.form.argEnum")} extra={L("operatorTools.cli.form.argEnumHint")}><Input /></Form.Item></Col>
                      <Col xs={12} md={4}><Form.Item name={[field.name, "minimum"]} label={L("operatorTools.cli.form.argMin")}><InputNumber style={{ width: "100%" }} /></Form.Item></Col>
                      <Col xs={12} md={4}><Form.Item name={[field.name, "maximum"]} label={L("operatorTools.cli.form.argMax")}><InputNumber style={{ width: "100%" }} /></Form.Item></Col>
                    </Row>
                  </div>
                ))}
                <Button type="dashed" icon={<PlusOutlined />} onClick={() => add({ name: "", flag: "", type: "string", mode: "value", required: false, description: "", enum_text: "", items_type: "string", minimum: null, maximum: null })} block>
                  {L("operatorTools.cli.form.addArgument")}
                </Button>
              </Space>
            )}
          </Form.List>
        </Form.Item>
        <OperatorExternalCliProjectionFields />
        <div className="operator-probe-box">
          <strong>{L("operatorTools.cli.probe.title")}</strong>
          <Space wrap>
            <Select
              value={probeEnvironment || undefined}
              placeholder={L("operatorTools.cli.probe.environment")}
              aria-label={L("operatorTools.cli.probe.environment")}
              options={profiles.map((profile) => ({ value: profile.profile_id, label: profile.title || profile.profile_id }))}
              onChange={setProbeEnvironment}
              style={{ minWidth: 220 }}
            />
            <Button loading={probing} onClick={() => void runProbe()}>{L("operatorTools.cli.probe.action")}</Button>
          </Space>
          {probeResult ? (
            <Alert
              type={probeResult.available ? "success" : "warning"}
              showIcon
              message={probeResult.available ? L("operatorTools.cli.probe.available") : L("operatorTools.cli.probe.unavailable")}
              description={probeResult.detail}
            />
          ) : null}
        </div>
      </Form>
    </Drawer>
  );
}
