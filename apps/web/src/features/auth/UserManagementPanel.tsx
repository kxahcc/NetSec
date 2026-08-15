import { useCallback, useEffect, useState } from "react";
import { Button, Form, Input, Modal, Select, Space, Table, Typography, message } from "antd";
import { UserAddOutlined } from "@ant-design/icons";

import { getAccessToken, type AuthUser } from "../../auth";
import { useAuth } from "./auth-context";

interface UserRow {
  user_id: string;
  username: string;
  role: string;
  email: string;
  created_at: string;
}

async function listUsers(): Promise<UserRow[]> {
  const resp = await fetch("/auth/users", {
    headers: { Authorization: `Bearer ${getAccessToken()}` },
  });
  if (!resp.ok) throw new Error("Failed to load users");
  const data = (await resp.json()) as { users: UserRow[] };
  return data.users;
}

async function createUser(payload: { username: string; password: string; role: string; email: string }) {
  const resp = await fetch("/auth/users", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${getAccessToken()}` },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) {
    const detail = (await resp.json().catch(() => ({}))) as { detail?: unknown };
    throw new Error(typeof detail.detail === "string" ? detail.detail : "Failed to create user");
  }
  return (await resp.json()) as { user: UserRow };
}

export function UserManagementPanel() {
  const { user } = useAuth();
  const [rows, setRows] = useState<UserRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState(false);
  const [form] = Form.useForm();

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      setRows(await listUsers());
    } catch (exc) {
      message.error(exc instanceof Error ? exc.message : "Failed to load users");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (user?.role === "admin") refresh();
  }, [user, refresh]);

  if (user?.role !== "admin") return null;

  async function onSubmit(values: { username: string; password: string; role: string; email?: string }) {
    try {
      await createUser({ ...values, email: values.email || "" });
      message.success(`User ${values.username} created`);
      setOpen(false);
      form.resetFields();
      refresh();
    } catch (exc) {
      message.error(exc instanceof Error ? exc.message : "Failed to create user");
    }
  }

  return (
    <div className="user-management-panel" style={{ marginTop: 16 }}>
      <Space style={{ width: "100%", justifyContent: "space-between", marginBottom: 8 }}>
        <Typography.Title level={5} style={{ margin: 0 }}>User management</Typography.Title>
        <Button type="primary" icon={<UserAddOutlined />} onClick={() => setOpen(true)}>
          Create user
        </Button>
      </Space>
      <Table<UserRow>
        rowKey="user_id"
        loading={loading}
        dataSource={rows}
        size="small"
        pagination={false}
        columns={[
          { title: "Username", dataIndex: "username" },
          { title: "Role", dataIndex: "role", width: 110 },
          { title: "Email", dataIndex: "email" },
          { title: "Created", dataIndex: "created_at", width: 200, render: (v: string) => (v ? new Date(v).toLocaleString() : "-") },
        ]}
      />
      <Modal
        title="Create user"
        open={open}
        onCancel={() => setOpen(false)}
        onOk={() => form.submit()}
        destroyOnClose
      >
        <Form form={form} layout="vertical" onFinish={onSubmit}>
          <Form.Item name="username" label="Username" rules={[{ required: true, min: 2, message: "Username required" }]}>
            <Input />
          </Form.Item>
          <Form.Item name="password" label="Password" rules={[{ required: true, min: 8, message: "8+ characters" }]}>
            <Input.Password />
          </Form.Item>
          <Form.Item name="email" label="Email">
            <Input />
          </Form.Item>
          <Form.Item name="role" label="Role" initialValue="user">
            <Select
              options={[
                { value: "user", label: "user" },
                { value: "viewer", label: "viewer" },
                { value: "admin", label: "admin" },
              ]}
            />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
}
