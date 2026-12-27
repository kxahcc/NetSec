import { useState } from "react";
import { Button, Card, Form, Input, Space, Typography, message } from "antd";

import {
  AUTH_REQUIRED_EVENT,
  changeAdminPassword,
  localizedAuthError,
} from "../../auth";
import { useI18n } from "../../i18n";

export function AdminPasswordPanel() {
  const { L } = useI18n();
  const [form] = Form.useForm();
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  async function submit(values: {
    current_password: string;
    new_password: string;
    confirm_password: string;
  }) {
    setError("");
    if (values.new_password !== values.confirm_password) {
      setError(L("auth.passwordMismatch"));
      return;
    }
    setSaving(true);
    try {
      await changeAdminPassword(values.current_password, values.new_password);
      form.resetFields();
      message.success(L("auth.passwordChanged"));
      window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT));
    } catch (exc) {
      const raw = exc instanceof Error ? exc.message : L("auth.passwordChangeFailed");
      setError(localizedAuthError(raw, L));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card className="settings-card" variant="borderless">
      <Space orientation="vertical" size={16} style={{ width: "100%" }}>
        <div>
          <Typography.Title level={5} style={{ margin: 0 }}>{L("auth.adminPasswordTitle")}</Typography.Title>
          <Typography.Text type="secondary">{L("auth.adminPasswordDescription")}</Typography.Text>
        </div>
        {error ? <Typography.Text type="danger">{error}</Typography.Text> : null}
        <Form form={form} layout="vertical" onFinish={submit} disabled={saving}>
          <Form.Item
            name="current_password"
            label={L("auth.currentPassword")}
            rules={[{ required: true, message: L("auth.currentPasswordRequired") }]}
          >
            <Input.Password autoComplete="current-password" />
          </Form.Item>
          <Form.Item
            name="new_password"
            label={L("auth.newPassword")}
            rules={[{ required: true, min: 8, max: 200, message: L("auth.passwordRule") }]}
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
          <Form.Item
            name="confirm_password"
            label={L("auth.confirmPassword")}
            dependencies={["new_password"]}
            rules={[
              { required: true, message: L("auth.confirmPasswordRequired") },
              ({ getFieldValue }) => ({
                validator(_, value) {
                  if (!value || getFieldValue("new_password") === value) return Promise.resolve();
                  return Promise.reject(new Error(L("auth.passwordMismatch")));
                },
              }),
            ]}
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
          <Button type="primary" htmlType="submit" loading={saving}>
            {L("auth.changePassword")}
          </Button>
        </Form>
      </Space>
    </Card>
  );
}
