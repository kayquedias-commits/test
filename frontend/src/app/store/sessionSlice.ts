/**
 * Authenticated session/principal store (Zustand).
 *
 * @security
 * Client-side claims in this store are advisory for UI gating ONLY. The backend
 * re-validates every action independently (Tech Spec §5.2 — client-supplied role
 * flags are ignored). Nothing here is a security boundary, and no value from this
 * store may be sent to the server as an authorization input.
 *
 * Values originate from a decoded JWT and are treated as untrusted strings:
 * consumers MUST render them through framework-native text nodes (React {value}).
 * Never pass them to dangerouslySetInnerHTML, innerHTML, or string-concatenated
 * DOM APIs.
 *
 * Memory-only by design (§6.10 — tokens are never persisted): no token strings
 * enter this store, and `clear()` fires on logout/401 so stale claims cannot leak
 * across sessions. This store does not participate in CSRF token management;
 * transport-level defenses live in the token store and the request-interceptor
 * layer. The store is intentionally never attached to `window`, and no devtools
 * middleware is registered.
 *
 * Writers (by contract): AuthProvider (login → setPrincipal, logout/401 → clear),
 * useMfaStepUp (step-up success → setMfaAcr). Ordering between a late-arriving
 * setPrincipal and a concurrent clear() is the writer's responsibility: the store
 * signature carries no request-generation token, so writers must not replay a
 * decoded token after a 401 has already cleared the session.
 */
import { create } from 'zustand';
import type { AuthPrincipal, Role } from '@/types/auth';

// ACR claim must be a bounded `urn:` URI; blocks malformed/oversized claims from
// an attacker-influenced token propagating into logs or UI strings uncontrolled.
const MFA_ACR_PATTERN = /^urn:[a-zA-Z0-9:\-]{1,128}$/;

const KNOWN_ROLES: readonly Role[] = ['viewer', 'generator', 'approver', 'admin'];

const MAX_CLAIMS_JSON_LENGTH = 4096;

function isValidPrincipal(value: unknown): value is AuthPrincipal {
  if (typeof value !== 'object' || value === null) return false;
  const p = value as Record<string, unknown>;

  if (typeof p.sub !== 'string' || p.sub.length === 0 || p.sub.length > 256) return false;
  if (!Array.isArray(p.roles) || p.roles.length === 0) return false;
  if (!p.roles.every((r) => (KNOWN_ROLES as readonly string[]).includes(r as string))) return false;
  if (p.jurisdiction !== undefined && p.jurisdiction !== null && typeof p.jurisdiction !== 'string') return false;
  if (p.mfa_acr !== undefined && p.mfa_acr !== null && typeof p.mfa_acr !== 'string') return false;

  try {
    if (JSON.stringify(value).length > MAX_CLAIMS_JSON_LENGTH) return false;
  } catch {
    return false;
  }
  return true;
}

export type SessionState = {
  principal: AuthPrincipal | null;
  /** Last satisfied step-up ACR claim for this session; null = not stepped up. */
  mfaAcr: string | null;
  setPrincipal(p: AuthPrincipal | null): void;
  hasRole(r: Role): boolean;
  setMfaAcr(a: string | null): void;
  /** Full logout reset (principal + mfaAcr) — atomic single write. */
  clear(): void;
};

// Frozen so test resets (resetAllStoresForTests) can never mutate the initial reference.
export const initialSessionState = Object.freeze({
  principal: null as AuthPrincipal | null,
  mfaAcr: null as string | null,
});

export const useSessionStore = create<SessionState>((set, get) => ({
  ...initialSessionState,

  setPrincipal: (p) => {
    if (p !== null && !isValidPrincipal(p)) {
      // Corrupt/malformed claims: refuse to keep partially-validated data.
      // Consumer distinguishes "corrupt session" from "not logged in" via its own context.
      console.warn('[session] rejected malformed principal claims; session cleared');
      set({ principal: null, mfaAcr: null });
      return;
    }
    set({ principal: p });
  },

  /**
   * @security WARNING — UX-only check. Returning true here grants nothing:
   * every server endpoint is independently authorized and the backend never
   * trusts client-supplied roles or MFA state. Never transmit the result.
   * Defined once inside the store creator, so the function identity is stable
   * across writes (selector-safe).
   */
  hasRole: (r) => get().principal?.roles?.includes(r) ?? false,

  setMfaAcr: (a) => {
    if (a !== null && !MFA_ACR_PATTERN.test(a)) {
      console.warn('[session] rejected non-conforming MFA ACR value');
      return;
    }
    set({ mfaAcr: a });
  },

  // Single atomic write: no intermediate render with principal/mfaAcr out of sync.
  clear: () => set({ principal: null, mfaAcr: null }),
}));

export const selectPrincipal = (s: SessionState) => s.principal;
