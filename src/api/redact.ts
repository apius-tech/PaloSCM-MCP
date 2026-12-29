const SECRET_KEY = /^key$|passw|secret|psk|pre_?shared|(private|api|auth|encryption|shared)[_-]?key|passphrase|phash|community|auth_?code|token|authorization|credential|cookie/i;

/** Masks every string and number stored under a secret-looking name, at any depth below it. */
export function redact(value: unknown, secret = false): unknown {
  if (Array.isArray(value)) return value.map((item) => redact(item, secret));
  if (value === null || typeof value !== "object") {
    return secret && (typeof value === "number" || (typeof value === "string" && value)) ? "***" : value;
  }
  const { name } = value as { name?: unknown };
  // Name/value pairs such as HTTP headers: { name: "X-Api-Key", value: "…" }.
  const secretPair = typeof name === "string" && SECRET_KEY.test(name);
  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => [key, redact(item, secret || SECRET_KEY.test(key) || (secretPair && key === "value"))]),
  );
}
