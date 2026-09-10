import { useState } from "react";
import { Alert, Button, Card, Form, Input, Space, Typography } from "antd";
import { LockOutlined, UserOutlined } from "@ant-design/icons";

import { localizedAuthError, login, register } from "../../auth";
import { useI18n } from "../../i18n";

export function LoginPage({
  allowSelfRegistration,
  onSuccess,
}: {
  allowSelfRegistration: boolean;
  onSuccess: () => void;
}) {
  const { L } = useI18n();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  async function submit(values: { username: string; password: string; email?: string }) {
    setError("");
    setSubmitting(true);
    try {
      if (mode === "login") {
        await login(values.username, values.password);
      } else {
        await register(values.username, values.password, values.email || "");
      }
      onSuccess();
    } catch (exc) {
      const raw = exc instanceof Error ? exc.message : L("auth.authFailed");
      setError(localizedAuthError(raw, L));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", background: "#f5f5f5" }}>
      <Card style={{ width: 380 }} styles={{ body: { padding: 32 } }}>
        <Space orientation="vertical" size={16} style={{ width: "100%" }}>
          <Typography.Title level={4} style={{ margin: 0, textAlign: "center" }}>
            NetSec Agent V2
          </Typography.Title>
          <Typography.Text type="secondary" style={{ display: "block", textAlign: "center" }}>
            {mode === "login" ? L("auth.signInSubtitle") : L("auth.createAccountSubtitle")}
          </Typography.Text>
          {error ? <Alert type="error" message={error} showIcon /> : null}
          <Form layout="vertical" onFinish={submit} disabled={submitting}>
            <Form.Item name="username" rules={[{ required: true, min: 2, max: 64, message: L("auth.usernameRequired") }]}>
              <Input prefix={<UserOutlined />} placeholder={L("auth.username")} autoComplete="username" />
            </Form.Item>
            {mode === "register" ? (
              <Form.Item name="email" rules={[{ type: "email", message: L("auth.invalidEmail") }]}>
                <Input placeholder={L("auth.emailOptional")} autoComplete="email" />
              </Form.Item>
            ) : null}
            <Form.Item name="password" rules={[{ required: true, min: 8, max: 200, message: L("auth.passwordRule") }]}>
              <Input.Password prefix={<LockOutlined />} placeholder={L("auth.password")} autoComplete={mode === "login" ? "current-password" : "new-password"} />
            </Form.Item>
            <Button type="primary" htmlType="submit" block loading={submitting}>
              {mode === "login" ? L("auth.signIn") : L("auth.createAccount")}
            </Button>
          </Form>
          {allowSelfRegistration ? (
            <Button type="link" block onClick={() => setMode(mode === "login" ? "register" : "login")}>
              {mode === "login" ? L("auth.needAccount") : L("auth.haveAccount")}
            </Button>
          ) : null}
        </Space>
      </Card>
    </div>
  );
}
