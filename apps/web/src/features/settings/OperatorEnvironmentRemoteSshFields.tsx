import { useEffect } from "react";
import { Col, Form, Input, InputNumber, Row, Switch } from "antd";

import { useI18n } from "../../i18n";


export function OperatorEnvironmentRemoteSshFields() {
  const { L } = useI18n();
  const form = Form.useFormInstance();
  const supportsBrowser = Boolean(Form.useWatch("supports_browser", form));
  useEffect(() => {
    if (!supportsBrowser) {
      form.setFieldValue("remote_browser_worker", false);
    }
  }, [form, supportsBrowser]);
  return (
    <>
      <Row gutter={16}>
        <Col xs={24} md={14}><Form.Item name="remote_host" label={L("operatorTools.env.form.remoteHost")} rules={[{ required: true, message: L("operatorTools.env.form.remoteRequired") }]}><Input placeholder="10.0.0.10" /></Form.Item></Col>
        <Col xs={12} md={5}><Form.Item name="remote_port" label={L("operatorTools.env.form.remotePort")}><InputNumber min={1} max={65535} style={{ width: "100%" }} /></Form.Item></Col>
        <Col xs={12} md={5}><Form.Item name="remote_user" label={L("operatorTools.env.form.remoteUser")}><Input placeholder="kali" /></Form.Item></Col>
      </Row>
      <Row gutter={16}>
        <Col xs={24} md={12}><Form.Item name="remote_known_hosts" label={L("operatorTools.env.form.remoteKnownHosts")} rules={[{ required: true, message: L("operatorTools.env.form.remoteRequired") }]}><Input placeholder="/home/kali/.ssh/known_hosts" /></Form.Item></Col>
        <Col xs={24} md={12}><Form.Item name="remote_identity" label={L("operatorTools.env.form.remoteIdentity")}><Input placeholder="/home/kali/.ssh/id_ed25519" /></Form.Item></Col>
      </Row>
      <Form.Item name="remote_workspace" label={L("operatorTools.env.form.remoteWorkspace")} extra={L("operatorTools.env.form.remoteWorkspaceHint")}><Input placeholder="/home/competitor/netsec" /></Form.Item>
      <Row gutter={16}>
        <Col xs={24} md={12}><Form.Item name="remote_proxy_jump" label={L("operatorTools.env.form.remoteProxyJump")} extra={L("operatorTools.env.form.remoteProxyJumpHint")}><Input placeholder="bastion@jump.example:22" /></Form.Item></Col>
        <Col xs={24} md={12}><Form.Item name="remote_certificate" label={L("operatorTools.env.form.remoteCertificate")} extra={L("operatorTools.env.form.remoteCertificateHint")}><Input placeholder="/home/kali/.ssh/id_ed25519-cert.pub" /></Form.Item></Col>
      </Row>
      <Form.Item name="remote_identities_only" label={L("operatorTools.env.form.remoteIdentitiesOnly")} valuePropName="checked"><Switch /></Form.Item>
      <Row gutter={16}>
        <Col xs={24} md={10}>
          <Form.Item name="remote_capability_worker" label={L("operatorTools.env.form.remoteCapabilityWorker")} valuePropName="checked" extra={L("operatorTools.env.form.remoteCapabilityWorkerHint")}>
            <Switch />
          </Form.Item>
        </Col>
        <Col xs={24} md={14}>
          <Form.Item name="remote_python_binary" label={L("operatorTools.env.form.remotePythonBinary")} extra={L("operatorTools.env.form.remotePythonBinaryHint")}>
            <Input placeholder="/home/kali/netsec/.venv/bin/python" />
          </Form.Item>
        </Col>
      </Row>
      <Form.Item
        name="remote_browser_worker"
        label={L("operatorTools.env.form.remoteBrowserWorker")}
        valuePropName="checked"
        extra={supportsBrowser
          ? L("operatorTools.env.form.remoteBrowserWorkerHint")
          : L("operatorTools.env.form.remoteBrowserWorkerDisabled")}
      >
        <Switch disabled={!supportsBrowser} />
      </Form.Item>
      <Form.Item
        name="remote_browser_executable"
        label={L("operatorTools.env.form.remoteBrowserExecutable")}
        extra={L("operatorTools.env.form.remoteBrowserExecutableHint")}
      >
        <Input placeholder="/usr/bin/chromium" />
      </Form.Item>
    </>
  );
}
