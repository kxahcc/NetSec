import { useEffect, useState, type ReactNode } from "react";
import { Spin } from "antd";
import { useQueryClient } from "@tanstack/react-query";

import {
  AUTH_REQUIRED_EVENT,
  AuthStatus,
  AuthUser,
  fetchAuthStatus,
  logout,
} from "../../auth";
import { AuthContext } from "./auth-context";
import { LoginPage } from "./LoginPage";

export function AuthGate({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<AuthStatus | null>(null);
  const [user, setUser] = useState<AuthUser | null>(null);

  useEffect(() => {
    let active = true;
    const refresh = async () => {
      const next = await fetchAuthStatus();
      if (!active) return;
      setStatus(next);
      setUser(next.current_user);
    };
    void refresh();
    const handleRequired = () => {
      queryClient.clear();
      void refresh();
    };
    window.addEventListener(AUTH_REQUIRED_EVENT, handleRequired);
    return () => {
      active = false;
      window.removeEventListener(AUTH_REQUIRED_EVENT, handleRequired);
    };
  }, [queryClient]);

  if (!status) {
    return (
      <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center" }}>
        <Spin size="large" />
      </div>
    );
  }

  const authRequired = Boolean(status.auth_enabled);
  const handleSuccess = (nextUser: AuthUser) => {
    queryClient.clear();
    setUser(nextUser);
    setStatus((current) => current ? {
      ...current,
      setup_required: false,
      setup_allowed: false,
      current_user: nextUser,
    } : current);
  };

  if (authRequired && (status.setup_required || !user)) {
    return (
      <LoginPage
        setupRequired={status.setup_required}
        setupAllowed={status.setup_allowed}
        onSuccess={handleSuccess}
      />
    );
  }

  async function handleLogout() {
    await logout();
    queryClient.clear();
    setUser(null);
    setStatus((current) => current ? { ...current, current_user: null } : current);
  }

  return (
    <AuthContext.Provider
      value={{
        user,
        authRequired,
        onLogout: handleLogout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}
