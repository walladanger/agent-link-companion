const secrets = new Set();
export function registerSecret(value) {
  if (typeof value === "string" && value.trim()) secrets.add(value.trim());
}
export function redact(value) {
  let out = String(value ?? "");
  for (const s of secrets) out = out.split(s).join("[REDACTED]");
  // redact common token patterns
  out = out.replace(/sk-[A-Za-z0-9]{20,}/g, "[REDACTED]");
  out = out.replace(/Bearer\s+[A-Za-z0-9._-]{16,}/g, "Bearer [REDACTED]");
  return out;
}