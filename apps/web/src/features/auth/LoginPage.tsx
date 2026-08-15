import { useState } from "react";
import { Alert, Button, Card, Form, Input, Space, Typography } from "antd";
import { LockOutlined, UserOutlined } from "@ant-design/icons";

import { login, register } from "../../auth";

export function LoginPage({
  allowSelfRegistration,
  onSuccess,
}: {
  allowSelfRegistration: boolean;
  onSuccess: () => void;
}) {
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
      setError(exc instanceof Error ? exc.message : "Authentication failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", background: "#f5f5f5" }}>
      <Card style={{ width: 380 }} styles={{ body: { padding: 32 } }}>
        <Space direction="vertical" size={16} style={{ width: "100%" }}>
          <Typography.Title level={4} style={{ margin: 0, textAlign: "center" }}>
            NetSec Agent V2
          </Typography.Title>
          <Typography.Text type="secondary" style={{ display: "block", textAlign: "center" }}>
            {mode === "login" ? "Sign in to your workspace" : "Create a new account"}
          </Typography.Text>
          {error ? <Alert type="error" message={error} showIcon /> : null}
          <Form layout="vertical" onFinish={submit} disabled={submitting}>
            <Form.Item name="username" rules={[{ required: true, min: 2, message: "Username is required" }]}>
              <Input prefix={<UserOutlined />} placeholder="Username" autoComplete="username" />
            </Form.Item>
            {mode === "register" ? (
              <Form.Item name="email" rules={[{ type: "email", message: "Invalid email" }]}>
                <Input placeholder="Email (optional)" autoComplete="email" />
              </Form.Item>
            ) : null}
            <Form.Item name="password" rules={[{ required: true, min: 8, message: "Password (8+ characters)" }]}>
              <Input.Password prefix={<LockOutlined />} placeholder="Password" autoComplete={mode === "login" ? "current-password" : "new-password"} />
            </Form.Item>
            <Button type="primary" htmlType="submit" block loading={submitting}>
              {mode === "login" ? "Sign in" : "Create account"}
            </Button>
          </Form>
          {allowSelfRegistration ? (
            <Button type="link" block onClick={() => setMode(mode === "login" ? "register" : "login")}>
              {mode === "login" ? "Need an account? Register" : "Already have an account? Sign in"}
            </Button>
          ) : null}
        </Space>
      </Card>
    </div>
  );
}
