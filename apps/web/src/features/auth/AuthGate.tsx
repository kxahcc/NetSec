import { useEffect, useState, type ReactNode } from "react";
import { Dropdown, Spin, Typography } from "antd";
import { UserOutlined } from "@ant-design/icons";

import { AuthStatus, clearSession, fetchAuthStatus, getStoredUser, logout } from "../../auth";
import { LoginPage } from "./LoginPage";

export function AuthGate({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus | null>(null);
  const [user, setUser] = useState(() => getStoredUser());

  useEffect(() => {
    fetchAuthStatus().then((s) => {
      setStatus(s);
      if (s.current_user) setUser(s.current_user);
      else setUser(getStoredUser());
    });
  }, []);

  if (!status) {
    return (
      <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center" }}>
        <Spin size="large" />
      </div>
    );
  }

  const authRequired = Boolean(status.auth_enabled);

  if (authRequired && !user) {
    return <LoginPage allowSelfRegistration={Boolean(status.allow_self_registration)} onSuccess={() => setUser(getStoredUser())} />;
  }

  const displayName = user?.username || "admin";
  const role = user?.role || "system";

  return (
    <>
      {authRequired ? (
        <div style={{ position: "fixed", top: 8, right: 16, zIndex: 2000 }}>
          <Dropdown
            menu={{
              items: [
                { key: "user", label: `${displayName} (${role})`, disabled: true },
                { type: "divider" },
                {
                  key: "logout",
                  label: "Sign out",
                  onClick: async () => {
                    await logout();
                    setUser(null);
                  },
                },
              ],
            }}
          >
            <Typography.Link style={{ display: "inline-flex", alignItems: "center", gap: 6, background: "#fff", padding: "4px 10px", borderRadius: 6, border: "1px solid #e8e8e8" }}>
              <UserOutlined /> {displayName}
            </Typography.Link>
          </Dropdown>
        </div>
      ) : null}
      {children}
    </>
  );
}
