/**
 * Session-time persistence of in-progress report parameter drafts.
 *
 * Thin, defensive wrapper over window.sessionStorage — best-effort only:
 * every failure degrades to a no-op/null and never surfaces an error to
 * the wizard UI. Drafts die with the tab by design (never localStorage).
 *
 * @security Stored payloads must be parameter-selector DTOs only (entity
 * ids, date ranges, filter bounds). NEVER store JWTs, refresh tokens,
 * session identifiers, financial amounts, or PII beyond entity ids the
 * user already sees. Values returned by loadDraft are structurally gated
 * here but the caller owns schema validation (report-config/validation.ts)
 * before use, and restored strings must be bound via framework
 * interpolation / textContent — never dangerouslySetInnerHTML or innerHTML.
 *
 * Draft lifecycle: a draft is cleared on successful submission or explicit
 * discard — never on successful load. The wizard re-anchors the analyst on
 * the step they were on, so the draft must survive restore.
 *
 * Consumption contracts (enforced by callers, documented here):
 * - saveDraft MUST be debounced (>= 500ms per change batch, payload kept
 *   under ~4KB) to avoid QuotaExceededError accumulation.
 * - clearAllDrafts MUST run synchronously in the logout handler before any
 *   navigation, and on token-expiry-without-reauth (caller owns the ~60s
 *   grace-period timer) to close the shared-workstation draft-bleed window.
 * - When isStorageAvailable() is false (private browsing / sandboxed
 *   iframe), the wizard shows a persistent warning: drafts cannot be saved.
 * - Recovery copy for each LoadResult status is rendered by the consuming
 *   page; ENVELOPE_VERSION and the version-mismatch value are developer
 *   diagnostics only and must never appear in user-facing copy.
 * - Restoring into the form must happen in a single commit with reserved
 *   input dimensions so populated values cause no layout shift (CLS).
 *
 * Known consumer keys:
 * - 'report-parameters': wizard draft (GenerateRequest-shaped DTO).
 * - 'redirect-context': route + non-secret query params + idempotency key
 *   only — never request headers or credential-bearing bodies.
 */

const PREFIX = 'finrep:draft:';
const ENVELOPE_VERSION = 1;

// Dev-time canary: drafts are a few KB; anything this large almost
// certainly means financial result data was serialized by mistake.
const MAX_PAYLOAD_CHARS = 8192;

const VALID_KEY = /^[a-zA-Z0-9\-_]+$/;

// Structural gate against prototype pollution (CWE-1321 / CWE-502) on
// sessionStorage content an XSS may have planted on this origin.
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export type DraftKey = 'report-parameters' | 'redirect-context';

interface DraftEnvelope {
  v: number;
  value: unknown;
}

export type LoadResult<T> =
  | { status: 'ok'; value: T }
  | { status: 'missing' }
  | { status: 'corrupt' }
  | { status: 'version_mismatch'; found: number }
  | { status: 'unavailable' };

function storage(): Storage | null {
  if (typeof window === 'undefined') return null;
  try {
    // The property access itself throws SecurityError in sandboxed
    // iframes and some private-browsing contexts — guard the getter,
    // not just the method calls.
    const s = window.sessionStorage;
    return s ?? null;
  } catch {
    return null;
  }
}

/** True when sessionStorage is reachable; false in SSR, sandboxed, or privacy modes. */
export function isStorageAvailable(): boolean {
  return storage() !== null;
}

/**
 * Persist a versioned draft envelope under PREFIX+key.
 * Returns true on success, false on any degradation (no throw).
 * Callers MUST debounce writes (>= 500ms per change batch).
 */
export function saveDraft<T>(key: string, value: T): boolean {
  if (!VALID_KEY.test(key)) return false;
  const s = storage();
  if (!s) return false;
  try {
    const serialized = JSON.stringify({ v: ENVELOPE_VERSION, value } as DraftEnvelope);
    if (serialized.length > MAX_PAYLOAD_CHARS) {
      // Key name only — never the payload — in any console output.
      console.warn(`formPersistence: draft payload for "${key}" exceeds size budget; saving anyway.`);
    }
    s.setItem(PREFIX + key, serialized);
    return true;
  } catch {
    // QuotaExceededError / SecurityError: draft persistence is
    // non-critical, degrade silently. Log the key name only.
    console.warn(`formPersistence: unable to save draft "${key}".`);
    return false;
  }
}

type ParseOutcome = { ok: true; envelope: DraftEnvelope } | { ok: false };

function parseEnvelope(raw: string): ParseOutcome {
  try {
    const parsed = JSON.parse(raw, (k, v) => (FORBIDDEN_KEYS.has(k) ? undefined : v)) as unknown;
    if (typeof parsed !== 'object' || parsed === null) return { ok: false };
    const envelope = parsed as Partial<DraftEnvelope>;
    if (typeof envelope.v !== 'number') return { ok: false };
    return { ok: true, envelope: envelope as DraftEnvelope };
  } catch {
    return { ok: false };
  }
}

/**
 * Load a draft with full status discrimination so the recovery UI can
 * render specific copy (restored / lost / unavailable). Never throws.
 * The returned value must still be schema-validated by the caller.
 */
export function loadDraftResult<T>(key: string): LoadResult<T> {
  if (!VALID_KEY.test(key)) return { status: 'missing' };
  const s = storage();
  if (!s) return { status: 'unavailable' };
  let raw: string | null;
  try {
    raw = s.getItem(PREFIX + key);
  } catch {
    return { status: 'unavailable' };
  }
  if (raw === null) return { status: 'missing' };
  const parsed = parseEnvelope(raw);
  if (!parsed.ok) {
    console.warn(`formPersistence: draft "${key}" could not be parsed.`);
    return { status: 'corrupt' };
  }
  if (parsed.envelope.v !== ENVELOPE_VERSION) {
    return { status: 'version_mismatch', found: parsed.envelope.v };
  }
  return { status: 'ok', value: parsed.envelope.value as T };
}

/**
 * Convenience wrapper: the draft value, or null for every non-ok status.
 * Prefer loadDraftResult when the UI distinguishes recovery scenarios.
 */
export function loadDraft<T = unknown>(key: string): T | null {
  const result = loadDraftResult<T>(key);
  return result.status === 'ok' ? result.value : null;
}

/** Remove a single draft, swallowing storage access errors. */
export function clearDraft(key: string): void {
  if (!VALID_KEY.test(key)) return;
  const s = storage();
  if (!s) return;
  try {
    s.removeItem(PREFIX + key);
  } catch {
    // Storage access failure on teardown is non-actionable.
  }
}

/**
 * Remove every PREFIX-owned draft (call on logout / forced session end).
 * Foreign keys on the same origin are left untouched. Never throws.
 */
export function clearAllDrafts(): void {
  const s = storage();
  if (!s) return;
  try {
    // Collect first, then remove: mutating during length-based iteration
    // would skip keys.
    const owned: string[] = [];
    for (let i = 0; i < s.length; i++) {
      const k = s.key(i);
      if (k !== null && k.startsWith(PREFIX) && k.length > PREFIX.length) {
        owned.push(k);
      }
    }
    for (const k of owned) {
      s.removeItem(k);
    }
  } catch {
    // Must never block the logout flow.
  }
}
