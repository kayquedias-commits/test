/**
 * Reactive auth provider: turns the imperative OIDC flow in oidc.ts into the
 * session state consumed by guards, menus, and hooks via `useAuth()`.
 *
 * Responsibilities:
 * - Boot the session once (handling the OIDC callback route) without ever
 *   rendering guards against a half-restored session.
 * - Keep the <=15-min access token silently refreshed before expiry so users
 *   mid-report are never dropped.
 * - On 401 or hard refresh failure, preserve navigation context (route +
 *   in-progress parameter draft) and route to /session-expired for one-click
 *   resume, rather than auto-looping into the IdP.
 *
 * @security The raw bearer token never enters React state or the context
 * value — it lives only in tokenStore and is attached by apiClient. Principal
 * claims come exclusively from the server-signed JWT (`decodeClaims`), and
 * `mfaAcr` is set only from the server-issued `acr` claim or the validated
 * step-up exchange, never from user input (fail-closed: null => step-up
 * required). Post-login navigation accepts only same-origin in-app paths
 * (CWE-601). Error surfaces use static copy only; token material, raw claims,
 * and IdP error strings are never logged or rendered.
 */

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { useNavigate } from 'react-router-dom';

import { apiClient } from '@/api/client';
import { useReportParametersStore } from '@/app/store/reportParametersSlice';
import { useSessionStore } from '@/app/store/sessionSlice';
import { toastBus } from '@/components/ui/Toast';
import { saveRedirectContext } from '@/auth/RedirectContextReplay';
import { useMfaStepUp } from '@/auth/useMfaStepUp';
import {
  beginLogin,
  completeLogin,
  consumeReturnPath,
  LoginError,
  logout as beginOidcLogout,
  MFA_STEP_UP_ACR,
  refreshSession as oidcRefreshSession,
  resolvePendingStepUp,
  StepUpCancelledError,
} from '@/auth/oidc';
import {
  clearTokens,
  decodeClaims,
  getAccessToken,
  getExpiresAt,
  isExpired,
} from '@/auth/tokenStore';
import type { AuthPrincipal } from '@/types/auth';

/** Session surface exposed to guards, menus, and hooks via `useAuth()`. */
export interface AuthValue {
  principal: AuthPrincipal | null;
  /** Same object as `principal`; kept for consumers (RedirectContextReplay) reading `user`. */
  user: AuthPrincipal | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  mfaAcr: string | null;
  /** Convenience flag only; the real gating lives in useMfaStepUp. Fail-closed. */
  requiresMfaStepUp: boolean;
  login: (returnTo?: string) => void;
  logout: () => void;
  refreshSession: () => Promise<boolean>;
}

export const AuthContext = createContext<AuthValue | null>(null);

export function useAuth(): AuthValue {
  const value = useContext(AuthContext);
  if (value === null) {
    throw new Error('useAuth() must be used inside an <AuthProvider>.');
  }
  return value;
}

// Refresh 90 s before `exp`; tokenStore.isExpired applies its own 60 s subtractive
// grace, so a healthy refresh always lands before guards observe expiry.
const REFRESH_LEAD_MS = 90_000;
// Backoff between visibility-triggered / transient refresh retries — one
// laptop-sleep or network blip must cause at most one attempt.
const REFRESH_RETRY_FLOOR_MS = 15_000;
const MAX_RETURN_PATH_CHARS = 2048;
const URL_SCHEME_TRICKERY = /(javascript|data|blob|vbscript):/i;

/**
 * Fail-closed same-origin path check, applied to every value handed to the
 * router after login (belt to oidc.ts's sanitizer, braces to the replay
 * consumer) so no storage-write path can turn login into an open redirect.
 */
function sanitizeReturnPath(candidate: unknown): string {
  if (typeof candidate !== 'string' || candidate.length === 0) return '/';
  if (candidate.length > MAX_RETURN_PATH_CHARS) return '/';
  if (!candidate.startsWith('/')) return '/';
  // '//' and '/\' are read as an authority component by URL parsers.
  if (candidate.startsWith('//') || candidate.startsWith('/\\')) return '/';
  if (candidate.includes('://') || URL_SCHEME_TRICKERY.test(candidate)) return '/';
  if (candidate.includes('..') || candidate.includes('\\')) return '/';
  if (!/^\/[A-Za-z0-9\-_/.?=&~#%@]*$/.test(candidate)) return '/';
  return candidate;
}

function samePrincipal(a: AuthPrincipal | null, b: AuthPrincipal | null): boolean {
  if (a === b) return true;
  if (a === null || b === null) return false;
  try {
    return JSON.stringify(a) === JSON.stringify(b);
  } catch {
    return false;
  }
}

// Module-level, never reset for the page life: a StrictMode double-effect or an
// HMR-adjacent remount must not re-exchange the one-time OIDC code or consume a
// single-use rotated refresh token twice. Session truth itself lives in the
// module-scoped tokenStore/Zustand store, so a provider remount reads it back.
let booted = false;

export interface AuthProviderProps {
  children: ReactNode;
}

export function AuthProvider({ children }: AuthProviderProps) {
  const navigate = useNavigate();
  const principal = useSessionStore((state) => state.principal);
  const mfaAcr = useSessionStore((state) => state.mfaAcr);
  const [isLoading, setIsLoading] = useState(true);

  const refreshTimer = useRef<number | null>(null);
  const refreshInFlight = useRef<Promise<boolean> | null>(null);
  const expiringRef = useRef(false);
  const loginRedirectPending = useRef(false);
  const lastRefreshAt = useRef(0);
  const refreshSessionRef = useRef<() => Promise<boolean>>(async () => false);

  const clearRefreshTimer = useCallback(() => {
    if (refreshTimer.current !== null) {
      window.clearTimeout(refreshTimer.current);
      refreshTimer.current = null;
    }
  }, []);

  const scheduleRefresh = useCallback(() => {
    clearRefreshTimer();
    // Server-trusted expiry from the signed `exp` claim only — never a
    // client-computed lifetime.
    const expiresAt = getExpiresAt();
    if (expiresAt === null) return;
    const delay = Math.max(expiresAt - Date.now() - REFRESH_LEAD_MS, 0);
    refreshTimer.current = window.setTimeout(() => {
      void refreshSessionRef.current();
    }, delay);
  }, [clearRefreshTimer]);

  const expireSession = useCallback(() => {
    // Synchronous ref check-and-set: parallel 401s rejected in one microtask
    // must not each save context and each push a route change (component state
    // would not dedup here — its updates are async).
    if (expiringRef.current) return;
    expiringRef.current = true;

    const { pathname, search } = window.location;
    if (principal === null && getAccessToken() === null && !pathname.startsWith('/login')) {
      // Anonymous 401 (e.g. a probe on a public-ish endpoint): nothing to preserve.
      expiringRef.current = false;
      return;
    }

    clearRefreshTimer();
    // Never persist the login/callback/expired routes themselves as a replay target.
    if (!pathname.startsWith('/login') && !pathname.startsWith('/session-expired')) {
      saveRedirectContext({ pathname, search }, useReportParametersStore.getState().params);
    }
    // Flush the debounced draft write synchronously before the transition.
    useReportParametersStore.getState().persist();
    useMfaStepUp.cancelPending(
      new StepUpCancelledError('Your session expired before the security check completed.', null),
    );
    clearTokens();
    useSessionStore.getState().clear();
    // /session-expired offers one-click resume; auto-looping into the IdP turns
    // an IdP outage into a redirect cycle the user cannot escape.
    navigate('/session-expired', { replace: true });
  }, [clearRefreshTimer, navigate, principal]);

  const settlePendingStepUp = useCallback(async () => {
    try {
      const token = await resolvePendingStepUp();
      // deliver() also writes the server-validated MFA_STEP_UP_ACR into the session store.
      if (token !== null) useMfaStepUp.deliver(token);
    } catch (error) {
      const cancellation =
        error instanceof StepUpCancelledError
          ? error
          : new StepUpCancelledError('Security verification could not be completed. Please try again.', null);
      useMfaStepUp.cancelPending(cancellation);
      // Static copy only: the error's own message/reason are never interpolated.
      toastBus.push({ tone: 'warning', title: 'Security check cancelled — you remain signed in.' });
    }
  }, []);

  const refreshSession = useCallback(async (): Promise<boolean> => {
    // Single-flight: a concurrent double-refresh would burn the single-use
    // rotation token twice and orphan the session.
    if (refreshInFlight.current !== null) {
      return refreshInFlight.current;
    }
    const inFlight = (async () => {
      lastRefreshAt.current = Date.now();
      let refreshed = false;
      try {
        refreshed = await oidcRefreshSession();
      } catch {
        refreshed = false;
      }
      if (refreshed) {
        // A 401 transition may have cleared the session while this was in
        // flight; never replay a decoded principal over an ended session.
        if (expiringRef.current) return true;
        const token = getAccessToken();
        if (token !== null) {
          const next = decodeClaims(token);
          // Referential stability: skip the store write when claims are unchanged
          // so useAuth consumers don't re-render on every silent refresh.
          if (!samePrincipal(useSessionStore.getState().principal, next)) {
            useSessionStore.getState().setPrincipal(next);
          }
        }
        clearRefreshTimer();
        scheduleRefresh();
        return true;
      }
      // oidc.refreshSession keeps the access token on transient failures (network
      // blip, 429/5xx) deliberately — retry shortly instead of destroying a live
      // session. Only a cleared token (server-side auth failure) ends the session.
      if (getAccessToken() === null) {
        expireSession();
        return false;
      }
      clearRefreshTimer();
      refreshTimer.current = window.setTimeout(() => {
        void refreshSessionRef.current();
      }, REFRESH_RETRY_FLOOR_MS);
      return false;
    })();
    refreshInFlight.current = inFlight;
    try {
      return await inFlight;
    } finally {
      refreshInFlight.current = null;
    }
  }, [clearRefreshTimer, expireSession, scheduleRefresh]);

  useEffect(() => {
    refreshSessionRef.current = refreshSession;
  }, [refreshSession]);

  const boot = useCallback(async () => {
    try {
      if (window.location.pathname === '/login/callback') {
        // completeLogin owns state/PKCE validation and performs no navigation;
        // the provider owns routing so the callback URL (with its one-time code)
        // is replaced out of history before any further await can observe it.
        const signedIn = await completeLogin();
        expiringRef.current = false;
        useSessionStore.getState().setPrincipal(signedIn);
        useSessionStore.getState().setMfaAcr(signedIn.mfa_acr);
        await settlePendingStepUp();
        navigate(sanitizeReturnPath(consumeReturnPath()), { replace: true });
        return;
      }

      if (getAccessToken() === null) return;

      if (isExpired()) {
        await refreshSession();
        return;
      }

      const restored = decodeClaims(getAccessToken() ?? '');
      useSessionStore.getState().setPrincipal(restored);
      useSessionStore.getState().setMfaAcr(restored.mfa_acr);
      scheduleRefresh();
    } catch (error) {
      // Corrupt token or failed callback exchange: fail closed to an anonymous
      // session. LoginError.userMessage is static pre-approved copy; nothing
      // derived from the raw error (or the token) reaches logs or the UI.
      clearTokens();
      useSessionStore.getState().clear();
      useMfaStepUp.cancelPending(
        new StepUpCancelledError('Sign-in could not be completed. Please try again.', null),
      );
      toastBus.push({
        tone: 'warning',
        title:
          error instanceof LoginError
            ? error.userMessage
            : 'We could not restore your session. Please sign in again.',
      });
      navigate('/login', { replace: true });
    } finally {
      setIsLoading(false);
    }
  }, [navigate, refreshSession, scheduleRefresh, settlePendingStepUp]);

  useEffect(() => {
    if (!booted) {
      booted = true;
      void boot();
    }

    const handleVisibility = () => {
      if (document.visibilityState !== 'visible') return;
      // Laptop-sleep case: the scheduled timer fires late; only act when the
      // token is actually stale, and never during boot, a pending IdP redirect,
      // a 401 transition, or an in-flight refresh.
      if (
        expiringRef.current ||
        loginRedirectPending.current ||
        refreshInFlight.current !== null ||
        getAccessToken() === null
      ) {
        return;
      }
      if (!isExpired()) return;
      if (Date.now() - lastRefreshAt.current < REFRESH_RETRY_FLOOR_MS) return;
      void refreshSessionRef.current();
    };
    document.addEventListener('visibilitychange', handleVisibility);
    return () => {
      document.removeEventListener('visibilitychange', handleVisibility);
    };
  }, [boot]);

  useEffect(() => {
    apiClient.setUnauthorizedHandler(() => {
      expireSession();
    });
    return () => {
      apiClient.setUnauthorizedHandler(null);
    };
  }, [expireSession]);

  useEffect(() => {
    if (principal === null || expiringRef.current) return undefined;
    scheduleRefresh();
    return clearRefreshTimer;
  }, [clearRefreshTimer, principal, scheduleRefresh]);

  const login = useCallback((returnTo?: string) => {
    const target = sanitizeReturnPath(
      returnTo ?? `${window.location.pathname}${window.location.search}`,
    );
    expiringRef.current = false;
    // Set before the first await so guards paint the boot skeleton instead of
    // flashing /login while the browser is still mid-redirect.
    loginRedirectPending.current = true;
    setIsLoading(true);
    void beginLogin(target).catch(() => {
      loginRedirectPending.current = false;
      setIsLoading(false);
    });
  }, []);

  const logout = useCallback(() => {
    clearRefreshTimer();
    refreshInFlight.current = null;
    expiringRef.current = false;
    loginRedirectPending.current = false;
    useMfaStepUp.cancelPending(
      new StepUpCancelledError('Sign-out cancelled the security check. No changes were made.', null),
    );
    clearTokens();
    useSessionStore.getState().clear();
    // RP-initiated logout performs the full-page IdP redirect landing on /login;
    // it never rejects, and the local session is already gone regardless.
    void beginOidcLogout().catch(() => undefined);
  }, [clearRefreshTimer]);

  const isAuthenticated = principal !== null && !isExpired();

  const value = useMemo<AuthValue>(
    () => ({
      principal,
      user: principal,
      isAuthenticated,
      isLoading,
      mfaAcr,
      requiresMfaStepUp: mfaAcr !== MFA_STEP_UP_ACR,
      login,
      logout,
      refreshSession,
    }),
    [principal, isAuthenticated, isLoading, mfaAcr, login, logout, refreshSession],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export default AuthProvider;
