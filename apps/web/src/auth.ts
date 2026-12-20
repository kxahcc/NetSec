/** Frontend auth adapter: token storage, /auth API calls and session state. */

export interface AuthUser {
  user_id: string;
  username: string;
  role: string;
  email: string;
  is_active?: boolean;
}

export interface AuthTokens {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
}

export interface AuthStatus {
  auth_enabled: boolean;
  allow_self_registration: boolean;
  current_user: AuthUser | null;
  is_system_mode?: boolean;
}

const ACCESS_KEY = "netsec.access_token";
const REFRESH_KEY = "netsec.refresh_token";
const USER_KEY = "netsec.auth_user";
const API_BASE_STORAGE_KEY = "netsec.v3.apiBase";
const CONTROL_PLANE_DEFAULT_PORT = 8000;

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
  if (lower.includes("self-registration is disabled")) return L("auth.selfRegistrationDisabled");
  if (lower.includes("username already exists")) return L("auth.usernameTaken");
  if (lower.includes("account is disabled") || lower.includes("user unavailable")) return L("auth.accountDisabled");
  if (lower.includes("authentication required") || lower.includes("invalid or expired token")) {
    return L("auth.sessionInvalid");
  }
  if (lower.includes("user not found")) return L("auth.userNotFound");
  return message;
}

export function getAccessToken(): string | null {
  return localStorage.getItem(ACCESS_KEY);
}

export function getRefreshToken(): string | null {
  return localStorage.getItem(REFRESH_KEY);
}

export function getStoredUser(): AuthUser | null {
  try {
    const raw = localStorage.getItem(USER_KEY);
    return raw ? (JSON.parse(raw) as AuthUser) : null;
  } catch {
    return null;
  }
}

export function storeSession(tokens: AuthTokens, user: AuthUser): void {
  localStorage.setItem(ACCESS_KEY, tokens.access_token);
  localStorage.setItem(REFRESH_KEY, tokens.refresh_token);
  localStorage.setItem(USER_KEY, JSON.stringify(user));
}

export function clearSession(): void {
  localStorage.removeItem(ACCESS_KEY);
  localStorage.removeItem(REFRESH_KEY);
  localStorage.removeItem(USER_KEY);
}

async function authJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(apiUrl(path), {
    ...init,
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
  try {
    return await authJson<AuthStatus>("/auth/status", {
      headers: getAccessToken() ? { Authorization: `Bearer ${getAccessToken()}` } : {},
    });
  } catch {
    return { auth_enabled: false, allow_self_registration: false, current_user: null };
  }
}

export async function login(username: string, password: string): Promise<{ user: AuthUser; tokens: AuthTokens }> {
  const payload = await authJson<{ user: AuthUser; tokens: AuthTokens }>("/auth/login", {
    method: "POST",
    body: JSON.stringify({ username, password }),
  });
  storeSession(payload.tokens, payload.user);
  return payload;
}

export async function register(username: string, password: string, email = ""): Promise<{ user: AuthUser; tokens: AuthTokens }> {
  const payload = await authJson<{ user: AuthUser; tokens: AuthTokens }>("/auth/register", {
    method: "POST",
    body: JSON.stringify({ username, password, email }),
  });
  storeSession(payload.tokens, payload.user);
  return payload;
}

export async function refreshSession(): Promise<boolean> {
  const refresh = getRefreshToken();
  if (!refresh) return false;
  try {
    const payload = await authJson<{ tokens: AuthTokens }>("/auth/refresh", {
      method: "POST",
      body: JSON.stringify({ refresh_token: refresh }),
    });
    const user = getStoredUser();
    if (user) storeSession(payload.tokens, user);
    else localStorage.setItem(ACCESS_KEY, payload.tokens.access_token);
    return true;
  } catch {
    clearSession();
    return false;
  }
}

export async function logout(): Promise<void> {
  const refresh = getRefreshToken();
  if (refresh) {
    try {
      await authJson("/auth/logout", { method: "POST", body: JSON.stringify({ refresh_token: refresh }) });
    } catch {
      /* best effort */
    }
  }
  clearSession();
}

/** True when the backend requires a login (auth_enabled). */
export function isAuthRequired(status: AuthStatus): boolean {
  return Boolean(status.auth_enabled);
}
