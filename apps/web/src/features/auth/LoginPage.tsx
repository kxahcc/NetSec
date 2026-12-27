import { useState } from "react";
import { Alert, Button, Card, Form, Input, Space, Typography } from "antd";
import { LockOutlined, UserOutlined } from "@ant-design/icons";

import {
  AuthUser,
  localizedAuthError,
  login,
  setupAdmin,
} from "../../auth";
import { useI18n } from "../../i18n";

export function LoginPage({
  setupRequired,
  setupAllowed,
  onSuccess,
}: {
  setupRequired: boolean;
  setupAllowed: boolean;
  onSuccess: (user: AuthUser) => void;
}) {
  const { L } = useI18n();
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const setupMode = setupRequired;

  async function submit(values: {
    username?: string;
    password: string;
    confirm_password?: string;
  }) {
    setError("");
    if (setupMode && values.password !== values.confirm_password) {
      setError(L("auth.passwordMismatch"));
      return;
    }
    setSubmitting(true);
    try {
      const user = setupMode
        ? await setupAdmin(values.password)
        : await login(values.username || "admin", values.password);
      onSuccess(user);
    } catch (exc) {
      const raw = exc instanceof Error ? exc.message : L("auth.authFailed");
      setError(localizedAuthError(raw, L));
    } finally {
      setSubmitting(false);
    }
  }

  const unavailableSetup = setupMode && !setupAllowed;
  return (
    <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", background: "#f5f5f5" }}>
      <Card style={{ width: 400 }} styles={{ body: { padding: 32 } }}>
        <Space orientation="vertical" size={16} style={{ width: "100%" }}>
          <Typography.Title level={4} style={{ margin: 0, textAlign: "center" }}>
            NetSec Agent V3
          </Typography.Title>
          <Typography.Text type="secondary" style={{ display: "block", textAlign: "center" }}>
            {setupMode ? L("auth.setupSubtitle") : L("auth.signInSubtitle")}
          </Typography.Text>
          {error ? <Alert type="error" title={error} showIcon /> : null}
          {unavailableSetup ? (
            <Alert
              type="warning"
              showIcon
              title={L("auth.setupUnavailableTitle")}
              description={L("auth.setupUnavailableDescription")}
            />
          ) : (
            <Form
              layout="vertical"
              initialValues={{ username: "admin" }}
              onFinish={submit}
              disabled={submitting}
            >
              {setupMode ? null : (
                <Form.Item name="username" rules={[{ required: true, message: L("auth.usernameRequired") }]}>
                  <Input prefix={<UserOutlined />} placeholder={L("auth.username")} autoComplete="username" />
                </Form.Item>
              )}
              <Form.Item
                name="password"
                rules={[{ required: true, min: 8, max: 200, message: L("auth.passwordRule") }]}
              >
                <Input.Password
                  prefix={<LockOutlined />}
                  placeholder={setupMode ? L("auth.newPassword") : L("auth.password")}
                  autoComplete={setupMode ? "new-password" : "current-password"}
                />
              </Form.Item>
              {setupMode ? (
                <Form.Item
                  name="confirm_password"
                  dependencies={["password"]}
                  rules={[
                    { required: true, message: L("auth.confirmPasswordRequired") },
                    ({ getFieldValue }) => ({
                      validator(_, value) {
                        if (!value || getFieldValue("password") === value) return Promise.resolve();
                        return Promise.reject(new Error(L("auth.passwordMismatch")));
                      },
                    }),
                  ]}
                >
                  <Input.Password
                    prefix={<LockOutlined />}
                    placeholder={L("auth.confirmPassword")}
                    autoComplete="new-password"
                  />
                </Form.Item>
              ) : null}
              <Button type="primary" htmlType="submit" block loading={submitting}>
                {setupMode ? L("auth.setupSubmit") : L("auth.signIn")}
              </Button>
            </Form>
          )}
        </Space>
      </Card>
    </div>
  );
}
