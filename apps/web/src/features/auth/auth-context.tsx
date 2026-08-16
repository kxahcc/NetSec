import { createContext, useContext } from "react";
import type { AuthUser } from "../../auth";

export interface AuthContextValue {
  user: AuthUser | null;
  authRequired: boolean;
  onLogout: () => void;
  openUserManagement: () => void;
}

export const AuthContext = createContext<AuthContextValue>({
  user: null,
  authRequired: false,
  onLogout: () => {},
  openUserManagement: () => {},
});

export function useAuth(): AuthContextValue {
  return useContext(AuthContext);
}
