/**
 * SECURITY INVARIANT: Memory-only token store.
 * - NEVER persist the token to web storage (local or session), cookies, IndexedDB, or any other
 *   durable client-side location. The absence of a durable copy is the XSS-exfiltration control.
 * - NEVER log token values or decoded claim values to console output or telemetry.
 * - Client-side decoding is for UI GATING ONLY. The server is the sole authority for authorization.
 * - Role filtering is fail-closed: unknown roles are dropped (not mapped to any permission).
 * - To survive a page reload, use silent-refresh via oidc.ts — never persistence.
 */

import type { AuthPrincipal, DataRestriction, Role } from '../types/auth';

// Grace is strictly subtractive: refresh triggers before the real `exp`, never after.
const CLOCK_SKEW_MS = 60_000;

const ALLOWED_ROLES: ReadonlySet<string> = new Set<Role>(['viewer', 'generator', 'approver', 'admin']);

let accessToken: string | null = null;
let expiresAt: number | null = null;

/** Returns the in-memory bearer token, or null when the session holds none. */
export function getAccessToken(): string | null {
  return accessToken;
}

/** UTC ms epoch at which the stored token expires, or null when it could not be derived. */
export function getExpiresAt(): number | null {
  return expiresAt;
}

/** True when no usable token is held or when `now` has reached `exp` minus the skew grace. */
export function isExpired(now: number = Date.now()): boolean {
  if (!accessToken || expiresAt === null) return true;
  return now >= expiresAt - CLOCK_SKEW_MS;
}

/**
 * Stores the bearer token and derives its expiry from the decoded `exp` claim.
 * Both fields are assigned in one synchronous block so no consumer can observe a
 * new token paired with a stale expiry.
 */
export function setAccessToken(t: string): void {
  if (typeof t !== 'string') {
    // Value deliberately not interpolated: error text reaches error boundaries and telemetry.
    throw new TypeError('Access token must be a string');
  }
  const payload = decodePayload(t);
  const exp = payload && typeof payload.exp === 'number' && Number.isFinite(payload.exp) ? payload.exp : null;
  accessToken = t;
  expiresAt = exp === null ? null : exp * 1000;
}

/** Drops token and expiry. Idempotent and side-effect free; safe from 401 and refresh-failure paths. */
export function clearTokens(): void {
  accessToken = null;
  expiresAt = null;
}

/**
 * Decodes a JWT payload for UI gating only and never throws. A malformed token yields the
 * minimal empty principal so guards render an access-issue state instead of crashing at boot.
 */
export function decodeClaims(t: string): AuthPrincipal {
  try {
    const payload = decodePayload(t);
    return payload === null ? minimalPrincipal() : toPrincipal(payload);
  } catch {
    return minimalPrincipal();
  }
}

function decodePayload(token: string): Record<string, unknown> | null {
  if (typeof token !== 'string') return null;
  const segments = token.split('.');
  if (segments.length < 3 || !segments[1]) return null;
  const base64 = segments[1].replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
  try {
    const parsed: unknown = JSON.parse(atob(padded));
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

function toPrincipal(payload: Record<string, unknown>): AuthPrincipal {
  const roles: Role[] = Array.isArray(payload.roles)
    ? payload.roles.filter((r): r is Role => typeof r === 'string' && ALLOWED_ROLES.has(r))
    : [];
  return {
    sub: typeof payload.sub === 'string' && payload.sub.length > 0 ? payload.sub : 'unknown',
    roles,
    jurisdiction: typeof payload.jurisdiction === 'string' ? payload.jurisdiction : null,
    data_restrictions: toDataRestriction(payload.data_restrictions),
    mfa_acr: typeof payload.acr === 'string' ? payload.acr : null,
  };
}

/**
 * Copies only the known restriction keys, so forged claim keys never reach UI state.
 * Absent claim => null (unrestricted beyond role+jurisdiction); present-but-malformed =>
 * an explicitly empty scope, which is the fail-closed reading.
 */
function toDataRestriction(value: unknown): DataRestriction | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'object' || Array.isArray(value)) {
    return { jurisdiction: null, account_ids: [], department_ids: [] };
  }
  const raw = value as Record<string, unknown>;
  const out: DataRestriction = {};
  if (typeof raw.jurisdiction === 'string' || raw.jurisdiction === null) {
    out.jurisdiction = raw.jurisdiction as string | null;
  }
  for (const key of ['entity_ids', 'account_ids', 'department_ids'] as const) {
    const ids = raw[key];
    if (ids === undefined) continue;
    if (ids === null) out[key] = null;
    else out[key] = isStringArray(ids) ? ids : [];
  }
  return out;
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((v) => typeof v === 'string');
}

function minimalPrincipal(): AuthPrincipal {
  return { sub: 'unknown', roles: [], jurisdiction: null, data_restrictions: null, mfa_acr: null };
}
