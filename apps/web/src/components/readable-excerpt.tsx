import type { ReactNode } from "react";

const ANSI_ESCAPE = /\x1b\[[0-?]*[ -/]*[@-~]/g;
const LONG_ENCODED_RUN = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{180,}={0,2}(?![A-Za-z0-9+/=])/g;
const CONTROL_CHARS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;
const BYTES_LITERAL = /^b(['"])([\s\S]*)\1$/;
const INLINE_SINGLE_BYTES = /(?<![A-Za-z0-9_])b'((?:\\.|[^'\\])*)'/g;
const INLINE_DOUBLE_BYTES = /(?<![A-Za-z0-9_])b"((?:\\.|[^"\\])*)"/g;
const HEX_ESCAPE = /\\(x[0-9a-fA-F]{2})/g;

function decodePythonBytesBody(body: string): string {
  return body.replace(
    /\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|n|r|t|\\|'|\")/g,
    (_match, token: string) => {
      if (token === "n") return "\n";
      if (token === "r") return "\r";
      if (token === "t") return "\t";
      if (token === "\\" || token === "'" || token === '"') return token;
      if (token.startsWith("x")) return String.fromCharCode(parseInt(token.slice(2), 16));
      if (token.startsWith("u")) return String.fromCharCode(parseInt(token.slice(2), 16));
      return token;
    },
  );
}

function decodeInlineBytesBody(body: string): string {
  for (const match of body.matchAll(HEX_ESCAPE)) {
    const byte = parseInt(match[1], 16);
    if (byte < 32 || byte >= 127) return "[binary data omitted]";
  }
  const decoded = decodePythonBytesBody(body);
  if ([...decoded].some((character) => {
    const code = character.charCodeAt(0);
    return code < 32 && !["\n", "\r", "\t"].includes(character);
  })) {
    return "[binary data omitted]";
  }
  return decoded;
}

export function normalizeReadableText(value: unknown, limit = 320): string {
  let raw = String(value ?? "")
    .replace(/\r\n?/g, "\n")
    .replace(ANSI_ESCAPE, "");
  const trimmed = raw.trim();
  const bytes = BYTES_LITERAL.exec(trimmed);
  if (bytes) raw = decodeInlineBytesBody(bytes[2]);
  raw = raw
    .replace(INLINE_SINGLE_BYTES, (_match, body: string) => decodeInlineBytesBody(body))
    .replace(INLINE_DOUBLE_BYTES, (_match, body: string) => decodeInlineBytesBody(body));
  raw = raw
    .replace(LONG_ENCODED_RUN, "[encoded data omitted]")
    .replace(CONTROL_CHARS, "");
  const lines = raw
    .split("\n")
    .map((line) => line.replace(/[ \t]+/g, " ").trim())
    .filter(Boolean);
  if (!lines.length) return "";
  const ceiling = Math.max(32, limit);
  if (lines.length === 1 && lines[0].length <= ceiling) return lines[0];
  const selected: string[] = [];
  let used = 0;
  for (const line of lines.slice(0, 3)) {
    const remaining = ceiling - used;
    if (remaining <= 0) break;
    const separator = selected.length ? " · " : "";
    const maximum = Math.min(180, remaining);
    let piece = line;
    if (piece.length > maximum) {
      piece = `${piece.slice(0, Math.max(1, maximum - 1)).trimEnd()}…`;
    }
    if (separator.length + piece.length > remaining) {
      piece = `${piece.slice(0, Math.max(1, remaining - separator.length - 1)).trimEnd()}…`;
    }
    selected.push(piece);
    used += separator.length + piece.length;
  }
  let result = selected.join(" · ");
  const hidden = lines.length - selected.length;
  if (hidden > 0 && result.length + 14 < ceiling) result += ` · +${hidden} lines`;
  if (result.length > ceiling) result = `${result.slice(0, ceiling - 1).trimEnd()}…`;
  return result;
}

export function ReadableExcerpt({
  text,
  limit = 320,
  className = "",
}: {
  text: unknown;
  limit?: number;
  className?: string;
}) {
  const content = normalizeReadableText(text, limit);
  if (!content) return null;
  return (
    <p className={`readable-excerpt${className ? ` ${className}` : ""}`}>
      {content}
    </p>
  );
}

export function TechnicalRawText({
  text,
  limit = 4000,
  children,
}: {
  text?: unknown;
  limit?: number;
  children?: ReactNode;
}) {
  if (children) return <div className="readable-raw-text">{children}</div>;
  const raw = String(text ?? "").slice(0, Math.max(200, limit));
  if (!raw) return null;
  return <pre className="readable-raw-text">{raw}</pre>;
}
