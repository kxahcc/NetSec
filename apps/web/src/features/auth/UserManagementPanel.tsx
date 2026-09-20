import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Avatar,
  Button,
  Card,
  Empty,
  Form,
  Input,
  Modal,
  Popconfirm,
  Select,
  Space,
  Statistic,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from "antd";
import type { ColumnsType } from "antd/es/table";
import {
  DeleteOutlined,
  EditOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SearchOutlined,
  TeamOutlined,
  UserAddOutlined,
  UserOutlined,
} from "@ant-design/icons";

import { getAccessToken, localizedAuthError, type AuthUser } from "../../auth";
import { useI18n } from "../../i18n";
import { useAuth } from "./auth-context";
import { formatTimestamp } from "../../product/time-format";

interface UserRow extends AuthUser {
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
}

type EditorMode = "create" | "edit";

const ROLE_OPTIONS = [
  { value: "admin", labelKey: "auth.roleAdmin", tone: "red" },
  { value: "user", labelKey: "auth.roleUser", tone: "blue" },
  { value: "viewer", labelKey: "auth.roleViewer", tone: "default" },
] as const;

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const resp = await fetch(path, {
    ...init,
    headers: {
      ...(init.body ? { "Content-Type": "application/json" } : {}),
      Authorization: `Bearer ${getAccessToken()}`,
      ...(init.headers || {}),
    },
  });
  const payload = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const detail = (payload as { detail?: unknown }).detail;
    if (typeof detail === "string") throw new Error(detail);
    throw new Error(`HTTP ${resp.status}`);
  }
  return payload as T;
}

function listUsers(): Promise<{ users: UserRow[] }> {
  return apiFetch("/auth/users");
}

function createUser(payload: { username: string; password: string; role: string; email?: string }) {
  return apiFetch<{ user: UserRow }>("/auth/users", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

function updateUser(
  userId: string,
  payload: { role?: string; email?: string; is_active?: boolean; password?: string },
) {
  return apiFetch<{ user: UserRow }>(`/auth/users/${userId}`, {
    method: "PATCH",
    body: JSON.stringify(payload),
  });
}

function deleteUser(userId: string) {
  return apiFetch<{ ok: boolean }>(`/auth/users/${userId}`, { method: "DELETE" });
}

function localizeError(exc: unknown, L: (key: string, vars?: Record<string, string | number | boolean>) => string, fallback: string): string {
  const raw = exc instanceof Error ? exc.message : fallback;
  return localizedAuthError(raw, (key) => L(key));
}

function formatDateTime(value: string | null, L: (key: string, vars?: Record<string, string | number | boolean>) => string): string {
  if (!value) return L("auth.never");
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "-";
  return formatTimestamp(value);
}

export function UserManagementPanel() {
  const { user } = useAuth();
  const { L } = useI18n();
  const [rows, setRows] = useState<UserRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [keyword, setKeyword] = useState("");
  const [editorOpen, setEditorOpen] = useState(false);
  const [editorMode, setEditorMode] = useState<EditorMode>("create");
  const [editingUser, setEditingUser] = useState<UserRow | null>(null);
  const [saving, setSaving] = useState(false);
  const [form] = Form.useForm();

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const data = await listUsers();
      setRows(data.users);
    } catch (exc) {
      message.error(localizeError(exc, L, L("auth.failedLoadUsers")));
    } finally {
      setLoading(false);
    }
  }, [L]);

  useEffect(() => {
    if (user?.role === "admin") void refresh();
  }, [user, refresh]);

  const stats = useMemo(() => {
    const admins = rows.filter((row) => row.role === "admin").length;
    const regular = rows.filter((row) => row.role === "user").length;
    const viewers = rows.filter((row) => row.role === "viewer").length;
    return { total: rows.length, admins, regular, viewers };
  }, [rows]);

  const filteredRows = useMemo(() => {
    const needle = keyword.trim().toLowerCase();
    if (!needle) return rows;
    return rows.filter(
      (row) =>
        row.username.toLowerCase().includes(needle) ||
        row.email.toLowerCase().includes(needle) ||
        row.role.toLowerCase().includes(needle),
    );
  }, [rows, keyword]);

  if (user?.role !== "admin") return null;

  function openCreate() {
    setEditorMode("create");
    setEditingUser(null);
    form.resetFields();
    form.setFieldsValue({ role: "user" });
    setEditorOpen(true);
  }

  function openEdit(record: UserRow) {
    setEditorMode("edit");
    setEditingUser(record);
    form.resetFields();
    form.setFieldsValue({
      username: record.username,
      email: record.email,
      role: record.role,
      is_active: record.is_active,
    });
    setEditorOpen(true);
  }

  async function submitEditor(values: {
    username: string;
    password?: string;
    email?: string;
    role: string;
    is_active?: boolean;
  }) {
    setSaving(true);
    try {
      if (editorMode === "create") {
        await createUser({
          username: values.username,
          password: values.password || "",
          role: values.role,
          email: values.email || "",
        });
        message.success(L("auth.userCreated"));
      } else if (editingUser) {
        await updateUser(editingUser.user_id, {
          role: values.role,
          email: values.email || "",
          is_active: values.is_active,
          password: values.password || undefined,
        });
        message.success(L("auth.userUpdated"));
      }
      setEditorOpen(false);
      form.resetFields();
      await refresh();
    } catch (exc) {
      message.error(localizeError(exc, L, L("auth.failedUpdateUser")));
    } finally {
      setSaving(false);
    }
  }

  async function removeUser(record: UserRow) {
    try {
      await deleteUser(record.user_id);
      message.success(L("auth.userDeleted"));
      await refresh();
    } catch (exc) {
      message.error(localizeError(exc, L, L("auth.failedDeleteUser")));
    }
  }

  async function toggleActive(record: UserRow, active: boolean) {
    try {
      const updated = await updateUser(record.user_id, { is_active: active });
      setRows((prev) => prev.map((row) => (row.user_id === updated.user.user_id ? updated.user : row)));
    } catch (exc) {
      message.error(localizeError(exc, L, L("auth.failedUpdateUser")));
      void refresh();
    }
  }

  const columns: ColumnsType<UserRow> = [
    {
      title: L("auth.user"),
      dataIndex: "username",
      render: (_: string, record) => (
        <Space size={10}>
          <Avatar size={34} icon={<UserOutlined />} style={{ background: roleTone(record.role).bg, color: "#fff" }}>
            {record.username.slice(0, 1).toUpperCase()}
          </Avatar>
          <Space orientation="vertical" size={0}>
            <Typography.Text strong>{record.username}</Typography.Text>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {record.email || "-"}
            </Typography.Text>
          </Space>
        </Space>
      ),
    },
    {
      title: L("auth.role"),
      dataIndex: "role",
      width: 130,
      render: (role: string) => {
        const option = ROLE_OPTIONS.find((item) => item.value === role);
        const tone = option?.tone === "red" ? "red" : option?.tone === "blue" ? "blue" : "default";
        return <Tag color={tone}>{L(option?.labelKey || "auth.roleUser")}</Tag>;
      },
    },
    {
      title: L("auth.status"),
      dataIndex: "is_active",
      width: 110,
      render: (active: boolean) =>
        active ? <Tag color="green">{L("auth.statusActive")}</Tag> : <Tag color="red">{L("auth.statusInactive")}</Tag>,
    },
    {
      title: L("auth.lastLogin"),
      dataIndex: "last_login_at",
      width: 190,
      render: (value: string | null) => (
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {formatDateTime(value, L)}
        </Typography.Text>
      ),
    },
    {
      title: L("auth.createdAt"),
      dataIndex: "created_at",
      width: 190,
      render: (value: string) => (
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {formatDateTime(value, L)}
        </Typography.Text>
      ),
    },
    {
      title: L("auth.actions"),
      key: "actions",
      width: 200,
      render: (_: unknown, record) => {
        const isSelf = record.user_id === user?.user_id;
        return (
          <Space size={4}>
            <Tooltip title={L("auth.editUser")}>
              <Button
                type="text"
                size="small"
                icon={<EditOutlined />}
                onClick={() => openEdit(record)}
                aria-label={L("auth.editUser")}
              />
            </Tooltip>
            {!isSelf ? (
              <Tooltip title={record.is_active ? L("auth.inactive") : L("auth.active")}>
                <Switch
                  size="small"
                  checked={record.is_active}
                  disabled={isSelf}
                  onChange={(checked) => void toggleActive(record, checked)}
                />
              </Tooltip>
            ) : (
              <Tag style={{ marginInlineEnd: 0 }}>{L("auth.statusActive")}</Tag>
            )}
            {!isSelf ? (
              <Popconfirm
                title={L("auth.deleteUserTitle")}
                description={L("auth.confirmDeleteUser", { username: record.username })}
                okText={L("common.delete")}
                cancelText={L("common.cancel")}
                okButtonProps={{ danger: true }}
                onConfirm={() => void removeUser(record)}
              >
                <Tooltip title={L("auth.deleteUser")}>
                  <Button type="text" size="small" danger icon={<DeleteOutlined />} aria-label={L("auth.deleteUser")} />
                </Tooltip>
              </Popconfirm>
            ) : null}
          </Space>
        );
      },
    },
  ];

  return (
    <Card className="user-management-card span-12" variant="borderless">
      <div className="user-management-head">
        <Space orientation="vertical" size={2}>
          <Typography.Title level={5} style={{ margin: 0 }}>
            <TeamOutlined style={{ marginRight: 8, color: "var(--accent)" }} />
            {L("auth.userManagement")}
          </Typography.Title>
          <Typography.Text type="secondary">{L("auth.users")} · {stats.total}</Typography.Text>
        </Space>
        <Space wrap>
          <Input
            className="user-management-search"
            allowClear
            prefix={<SearchOutlined />}
            placeholder={L("auth.searchUsers")}
            value={keyword}
            onChange={(event) => setKeyword(event.target.value)}
          />
          <Button icon={<ReloadOutlined />} onClick={() => void refresh()}>
            {L("auth.refresh")}
          </Button>
          <Button type="primary" icon={<UserAddOutlined />} onClick={openCreate}>
            {L("auth.createUser")}
          </Button>
        </Space>
      </div>

      <div className="user-management-stats">
        <Statistic title={L("auth.totalUsers")} value={stats.total} prefix={<TeamOutlined />} />
        <Statistic title={L("auth.admins")} value={stats.admins} prefix={<SafetyCertificateOutlined />} />
        <Statistic title={L("auth.regularUsers")} value={stats.regular} prefix={<UserOutlined />} />
        <Statistic title={L("auth.viewers")} value={stats.viewers} prefix={<UserOutlined />} />
      </div>

      <Table<UserRow>
        className="user-management-table"
        rowKey="user_id"
        loading={loading}
        dataSource={filteredRows}
        size="middle"
        pagination={{ pageSize: 10, showSizeChanger: false, hideOnSinglePage: true }}
        locale={{ emptyText: <Empty description={L("auth.noUsers")} /> }}
        columns={columns}
      />

      <Modal
        title={editorMode === "create" ? L("auth.createUserTitle") : L("auth.editUserTitle")}
        open={editorOpen}
        onCancel={() => setEditorOpen(false)}
        onOk={() => form.submit()}
        confirmLoading={saving}
        destroyOnClose
        width={460}
      >
        <Form form={form} layout="vertical" onFinish={submitEditor}>
          <Form.Item
            name="username"
            label={L("auth.username")}
            rules={[{ required: true, min: 2, max: 64, message: L("auth.usernameRequired") }]}
          >
            <Input autoComplete="off" disabled={editorMode === "edit"} />
          </Form.Item>
          <Form.Item
            name="password"
            label={editorMode === "edit" ? L("auth.newPassword") : L("auth.password")}
            extra={editorMode === "edit" ? L("auth.newPasswordHint") : undefined}
            rules={
              editorMode === "create"
                ? [{ required: true, min: 8, max: 200, message: L("auth.passwordRule") }]
                : [{ min: 8, max: 200, message: L("auth.passwordRule") }]
            }
          >
            <Input.Password autoComplete="new-password" />
          </Form.Item>
          <Form.Item name="email" label={L("auth.emailOptional")} rules={[{ type: "email", message: L("auth.invalidEmail") }]}>
            <Input autoComplete="off" />
          </Form.Item>
          <Form.Item name="role" label={L("auth.role")} rules={[{ required: true }]}>
            <Select
              options={ROLE_OPTIONS.map((option) => ({ value: option.value, label: L(option.labelKey) }))}
            />
          </Form.Item>
          {editorMode === "edit" ? (
            <Form.Item name="is_active" label={L("auth.status")} valuePropName="checked" initialValue={true}>
              <Switch checkedChildren={L("auth.active")} unCheckedChildren={L("auth.inactive")} />
            </Form.Item>
          ) : null}
        </Form>
      </Modal>
    </Card>
  );
}

function roleTone(role: string): { bg: string } {
  switch (role) {
    case "admin":
      return { bg: "#d4380d" };
    case "viewer":
      return { bg: "#8c8c8c" };
    default:
      return { bg: "#1677ff" };
  }
}
