type Localizer = (
  keyOrZh: string,
  params?: Record<string, string | number | boolean>,
) => string;

function normalizedToken(value: string | null | undefined): string {
  return String(value || "").trim().toLowerCase().replace(/[.\s-]+/g, "_");
}

function humanize(value: string | null | undefined): string {
  const raw = normalizedToken(value);
  if (!raw) return "";
  return raw
    .split("_")
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

const FIXED_ACTOR_KEYS: Record<string, string> = {
  operator: "generated.operator",
  control_plane: "generated.controlPlane",
  platform: "generated.controlPlane",
  runtime: "generated.runtime",
  system: "generated.controlPlane",
};

export function eventTypeLabel(
  value: string | null | undefined,
  L: Localizer,
): string {
  const token = normalizedToken(value);
  if (!token) return "";
  const key = `runtimeV3.event.${token}`;
  const label = L(key);
  return label === key ? humanize(value) : label;
}

export function actorLabel(
  value: string | null | undefined,
  L: Localizer,
): string {
  const token = normalizedToken(value);
  if (!token) return "";
  const fixedKey = FIXED_ACTOR_KEYS[token];
  if (fixedKey) return L(fixedKey);
  const roleKey = `runtimeV3.role.${token}.label`;
  const roleLabel = L(roleKey);
  if (roleLabel !== roleKey) return roleLabel;
  return humanize(value) || "-";
}

export function statusLabel(
  value: string | null | undefined,
  L: Localizer,
): string {
  const token = normalizedToken(value);
  if (!token) return "-";
  const statusKey = `runtimeV3.status.${token}`;
  const statusText = L(statusKey);
  if (statusText !== statusKey) return statusText;
  const terminalKey = `runtimeV3.terminal.${token}`;
  const terminalText = L(terminalKey);
  if (terminalText !== terminalKey) return terminalText;
  const unknownTerminal = L("runtimeV3.terminal.unknown", { value: String(value || "") });
  return unknownTerminal === "runtimeV3.terminal.unknown" ? "-" : unknownTerminal;
}
