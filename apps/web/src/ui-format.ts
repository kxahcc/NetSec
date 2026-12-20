export function compact(value: unknown, maxLength = 120): string {
  const text = String(value ?? "-");
  return text.length > maxLength ? `${text.slice(0, maxLength - 3)}...` : text;
}
