const registry = new Map<string, string>();

function _randomUuid(): string {
  const c = globalThis.crypto;
  if (c && typeof c.randomUUID === "function") {
    return c.randomUUID().toLowerCase();
  }
  if (!c || typeof c.getRandomValues !== "function") {
    throw new Error("Web Crypto API is unavailable; cannot generate an idempotency key.");
  }
  const bytes = new Uint8Array(16);
  c.getRandomValues(bytes);
  // RFC 4122 §4.4: version nibble 4 and variant bits 10xx must be set explicitly.
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex: string[] = [];
  for (const byte of bytes) {
    hex.push(byte.toString(16).padStart(2, "0"));
  }
  return (
    hex.slice(0, 4).join("") +
    "-" +
    hex.slice(4, 6).join("") +
    "-" +
    hex.slice(6, 8).join("") +
    "-" +
    hex.slice(8, 10).join("") +
    "-" +
    hex.slice(10, 16).join("")
  );
}

/** Returns the idempotency key bound to submissionId, minting and binding one on first use; without a submissionId, generates an unbound key. */
export function createIdempotencyKey(submissionId?: string): string {
  if (!submissionId) {
    return _randomUuid();
  }
  const existing = registry.get(submissionId);
  if (existing) {
    return existing;
  }
  const key = _randomUuid();
  registry.set(submissionId, key);
  return key;
}

/** Non-mutating lookup of the key bound to submissionId; null when none is bound. */
export function peekIdempotencyKey(submissionId: string): string | null {
  return registry.get(submissionId) ?? null;
}

/** Unbinds the key so the next createIdempotencyKey for submissionId mints a fresh UUID. */
export function resetIdempotencyKey(submissionId: string): void {
  registry.delete(submissionId);
}
