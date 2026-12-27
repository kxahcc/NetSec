/** Single-admin browser authentication over same-site HttpOnly session cookies. */

export interface AuthUser {
  user_id: string;
  username: string;
  is_active?: boolean;
  created_at?: string;
  last_login_at?: string | null;
}

export interface AuthStatus {
  auth_enabled: boolean;
  setup_required: boolean;
  setup_allowed: boolean;
  current_user: AuthUser | null;
}

const API_BASE_STORAGE_KEY = "netsec.v3.apiBase";
const CONTROL_PLANE_DEFAULT_PORT = 8000;

export const AUTH_REQUIRED_EVENT = "netsec:auth-required";

export function apiUrl(path: string): string {
  if (/^https?:\/\//i.test(path)) return path;
  const base = authApiBase();
  return base ? `${base}${path.startsWith("/") ? path : `/${path}`}` : path;
}

function authApiBase(): string {
  const configured = String(import.meta.env.VITE_NETSEC_API_BASE || "").trim().replace(/\/+$/, "");
  if (configured) return configured;
  if (typeof window === "undefined") return "";
  const stored = window.localStorage.getItem(API_BASE_STORAGE_KEY)?.trim().replace(/\/+$/, "");
  if (stored) return stored;
  const { protocol, hostname, port } = window.location;
  if (port === "4173" || port === "5173") {
    return `${protocol}//${hostname || "127.0.0.1"}:${CONTROL_PLANE_DEFAULT_PORT}`;
  }
  return "";
}

export type AuthErrorLocalizer = (key: string) => string;

/** Map backend auth error strings to localized UI messages. */
export function localizedAuthError(message: string, L: AuthErrorLocalizer): string {
  const lower = message.toLowerCase();
  if (lower.includes("invalid credentials")) return L("auth.invalidCredentials");
  if (lower.includes("too many login attempts")) return L("auth.rateLimited");
  if (lower.includes("admin account already exists")) return L("auth.setupAlreadyComplete");
  if (lower.includes("authentication is disabled")) return L("auth.disabled");
  if (lower.includes("authentication required") || lower.includes("invalid or expired token")) {
    return L("auth.sessionInvalid");
  }
  if (lower.includes("password must be at least")) return L("auth.passwordRule");
  if (lower.includes("current password is invalid")) return L("auth.currentPasswordInvalid");
  return message;
}

async function authJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(apiUrl(path), {
    ...init,
    credentials: "include",
    headers: { "Content-Type": "application/json", ...(init.headers || {}) },
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = (payload as { detail?: unknown }).detail;
    throw new Error(typeof detail === "string" ? detail : `HTTP ${response.status}`);
  }
  return payload as T;
}

export async function fetchAuthStatus(): Promise<AuthStatus> {
  if (typeof window !== "undefined") {
    // Remove bearer-token leftovers from the retired multi-user implementation.
    for (const key of ["netsec.access_token", "netsec.refresh_token", "netsec.auth_user"]) {
      window.localStorage.removeItem(key);
    }
  }
  try {
    return await authJson<AuthStatus>("/auth/status");
  } catch {
    return {
      auth_enabled: false,
      setup_required: false,
      setup_allowed: false,
      current_user: null,
    };
  }
}

export async function login(username: string, password: string): Promise<AuthUser> {
  const payload = await authJson<{ user: AuthUser }>("/auth/login", {
    method: "POST",
    body: JSON.stringify({ username, password }),
  });
  return payload.user;
}

export async function setupAdmin(password: string): Promise<AuthUser> {
  const payload = await authJson<{ user: AuthUser }>("/auth/setup", {
    method: "POST",
    body: JSON.stringify({ password }),
  });
  return payload.user;
}

export async function changeAdminPassword(
  currentPassword: string,
  newPassword: string,
): Promise<void> {
  await authJson("/auth/password", {
    method: "POST",
    body: JSON.stringify({
      current_password: currentPassword,
      new_password: newPassword,
    }),
  });
}

export async function logout(): Promise<void> {
  try {
    await authJson("/auth/logout", { method: "POST", body: "{}" });
  } catch {
    /* best effort: AuthGate clears local state even if the socket is already gone */
  }
}
