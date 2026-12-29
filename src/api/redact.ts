const SECRET_KEY = /^key$|passw|secret|psk|pre_?shared|private_?key|passphrase|phash|community|auth_?code|token/i;

/** Masks string values stored under secret-looking names, at any depth. */
export function redact(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redact);
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => [
      key,
      typeof item === "string" && item && SECRET_KEY.test(key) ? "***" : redact(item),
    ]),
  );
}
