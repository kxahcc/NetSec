import { useEffect, useState, type ReactNode } from "react";
import { Spin } from "antd";

import { AuthStatus, clearSession, fetchAuthStatus, getStoredUser, logout } from "../../auth";
import { AuthContext } from "./auth-context";
import { LoginPage } from "./LoginPage";

export function AuthGate({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus | null>(null);
  const [user, setUser] = useState(() => getStoredUser());

  useEffect(() => {
    fetchAuthStatus().then((s) => {
      setStatus(s);
      if (s.current_user) {
        setUser(s.current_user);
      } else {
        // Server reports no valid session: drop any stale local session.
        clearSession();
        setUser(null);
      }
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
    return (
      <LoginPage
        allowSelfRegistration={Boolean(status.allow_self_registration)}
        onSuccess={() => setUser(getStoredUser())}
      />
    );
  }

  async function handleLogout() {
    await logout();
    setUser(null);
  }

  return (
    <AuthContext.Provider
      value={{
        user,
        authRequired,
        onLogout: handleLogout,
        openUserManagement: () => window.dispatchEvent(new CustomEvent("netsec:open-user-management")),
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}
