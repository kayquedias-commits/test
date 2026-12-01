/**
 * OIDC authorization-code + PKCE orchestration against the external Identity Provider.
 *
 * SECURITY INVARIANTS:
 * - The access token lives only in module memory (tokenStore). Nothing refreshable is in JS reach:
 *   the refresh token is an httpOnly SameSite=Strict cookie rotated server-side.
 * - sessionStorage holds exactly two keys and both are non-secret by design: an opaque relative
 *   route and a human-readable step-up reason. Never add tokens, claims, or financial values here.
 * - PKCE (S256), `state`, and `nonce` are owned by oidc-client-ts. Never override `stateStore`
 *   or downgrade the code-challenge-method: that handling is the redirect-leg CSRF control.
 * - The PKCE verifier is owned by the library and must never be handled by application code.
 */

import { OidcClient } from 'oidc-client-ts';
import type { OidcClientSettings } from 'oidc-client-ts';

import {
  clearTokens,
  decodeClaims,
  getAccessToken,
  getExpiresAt,
  setAccessToken,
} from './tokenStore';
import type { AuthPrincipal, StepUpToken } from '../types/auth';

/** Elevated-authentication `acr` requested for MFA step-up. Agreed via the auth DTO contract. */
export const MFA_STEP_UP_ACR = 'urn:mace:incommon:iap:silver';

/**
 * Dispatched synchronously before the browser leaves for the IdP, so the SPA shell can show a
 * pending state within ~100 ms of the click instead of a blank frame (Doherty's law).
 */
export const LOGIN_REDIRECT_INITIATED_EVENT = 'auth:login-redirect-initiated';

// Non-secret per design. Adding a secret here widens the XSS blast radius.
const RETURN_TO_KEY = 'auth.returnTo';
const PENDING_STEP_UP_KEY = 'auth.pendingStepUp';

const CALLBACK_PATH = '/login/callback';
const REQUEST_TIMEOUT_MS = 5000;
const TOKEN_BEARING_FRAGMENT_PARAM = /(access_token|id_token|refresh_token)/i;
const URL_SCHEME_TRICKERY = /(javascript|data|blob|vbscript):/i;

/** Raised when a login redirect or its callback could not produce a session. Safe to render. */
export class LoginError extends Error {
  readonly userMessage: string;
  readonly errorCode: string | null;

  constructor(userMessage: string, errorCode: string | null = null) {
    super(userMessage);
    this.name = 'LoginError';
    this.userMessage = userMessage;
    this.errorCode = errorCode;
  }
}

/** Raised when the user returns from a step-up challenge without carrying the required `acr`. */
export class StepUpCancelledError extends Error {
  readonly reason: string | null;

  constructor(message: string, reason: string | null = null) {
    super(message);
    this.name = 'StepUpCancelledError';
    this.reason = reason;
  }
}

interface PendingStepUp {
  reason: string | null;
  requestedAt: string;
}

function readEnv(name: string): string {
  const env = import.meta.env as unknown as Record<string, string | undefined>;
  return typeof env[name] === 'string' ? (env[name] as string).trim() : '';
}

/**
 * Fail-fast issuer validation: a half-configured auth seam must never boot into a silent redirect
 * to https://undefined/authorize. Throwing at module evaluation makes the misconfiguration loud.
 */
function resolveIssuerOrigin(): string {
  let parsed: URL;
  try {
    parsed = new URL(readEnv('VITE_OIDC_ISSUER'));
  } catch {
    throw new Error('OIDC misconfiguration: VITE_OIDC_ISSUER must be an https:// URL with a hostname');
  }
  if (parsed.protocol !== 'https:' || parsed.hostname.length === 0) {
    throw new Error('OIDC misconfiguration: VITE_OIDC_ISSUER must be an https:// URL with a hostname');
  }
  return parsed.origin;
}

const issuerOrigin = resolveIssuerOrigin();

const clientId = readEnv('VITE_OIDC_CLIENT_ID');
if (clientId.length === 0) {
  throw new Error('OIDC misconfiguration: VITE_OIDC_CLIENT_ID is required for a public PKCE client');
}

const audience = readEnv('VITE_OIDC_AUDIENCE');

/** Inline provider metadata keeps boot independent of discovery and portable across environments. */
export const oidcConfig: OidcClientSettings = {
  authority: issuerOrigin,
  client_id: clientId,
  redirect_uri: `${window.location.origin}${CALLBACK_PATH}`,
  post_logout_redirect_uri: `${window.location.origin}/login`,
  response_type: 'code',
  scope: 'openid profile roles email',
  response_mode: 'query',
  ...(audience.length > 0 ? { audience } : {}),
  metadata: {
    issuer: issuerOrigin,
    authorization_endpoint: `${issuerOrigin}/authorize`,
    token_endpoint: `${issuerOrigin}/token`,
    userinfo_endpoint: `${issuerOrigin}/userinfo`,
    jwks_uri: `${issuerOrigin}/.well-known/jwks.json`,
    end_session_endpoint: `${issuerOrigin}/logout`,
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
  },
};

const oidcClient = new OidcClient(oidcConfig);

let redirecting = false;

/**
 * Normalizes a post-auth route to a same-origin absolute path. Accepts percent-encoded path and
 * query characters (filtered-report URLs must survive) and returns null for anything that could
 * escape the origin: protocol-relative, scheme-prefixed, credential-style, or token-bearing input.
 */
function sanitizeReturnPath(value: unknown): string | null {
  if (typeof value !== 'string' || value.length === 0 || !value.startsWith('/')) return null;
  // `//host` and `/\host` are both read as an authority component by URL parsers.
  if (value.startsWith('//') || value.startsWith('/\\')) return null;
  if (value.includes('://') || URL_SCHEME_TRICKERY.test(value)) return null;

  const withoutFragment = value.split('#')[0];
  if (value.includes('#') && TOKEN_BEARING_FRAGMENT_PARAM.test(value.slice(value.indexOf('#') + 1))) {
    return null;
  }

  if (withoutFragment.split(/[?#]/)[0].includes('@')) return null;

  try {
    // Fixed base turns any escape attempt into a different origin, which we then reject.
    const resolved = new URL(withoutFragment, 'http://localhost');
    if (resolved.origin !== 'http://localhost') return null;
    return resolved.pathname + resolved.search;
  } catch {
    return null;
  }
}

/** Fetch with a hard deadline; a hung connection must not stall the auth state machine. */
async function fetchWithTimeout(input: string, init: RequestInit): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    return await fetch(input, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Sends the browser to the IdP for login, optionally requesting elevated authentication (step-up).
 * `returnTo` is normalized before it is stored. Full-page navigation is inherent to the code flow:
 * the SPA re-boots on the callback route and `completeLogin` resumes the session there.
 */
export async function beginLogin(returnTo: string, opts?: { mfa?: boolean; reason?: string }): Promise<void> {
  // Double-click or repeated Enter must not open a second IdP round-trip.
  if (redirecting) return;
  redirecting = true;

  try {
    writeSession(RETURN_TO_KEY, sanitizeReturnPath(returnTo) ?? '/');

    if (opts?.mfa) {
      const pending: PendingStepUp = {
        reason: typeof opts.reason === 'string' ? opts.reason : null,
        requestedAt: new Date().toISOString(),
      };
      writeSession(PENDING_STEP_UP_KEY, JSON.stringify(pending));
    }

    window.dispatchEvent(new Event(LOGIN_REDIRECT_INITIATED_EVENT));

    await oidcClient.signinRedirect({
      prompt: 'login',
      // `acr_values` is only ever this constant; never sourced from a route, query, or storage.
      extraQueryParams: opts?.mfa ? { acr_values: MFA_STEP_UP_ACR } : {},
    });
  } catch (error) {
    redirecting = false;
    throw error;
  }
}

/**
 * Exchanges the redirect `code` for the session and returns the decoded principal.
 * Must run only while `location.pathname === '/login/callback'`; it performs no navigation, so the
 * caller owns routing and no boot-time re-render loop can originate here.
 * @throws {LoginError} with a user-facing message when the IdP reported an error or returned no token.
 */
export async function completeLogin(): Promise<AuthPrincipal> {
  const queryParams = new URLSearchParams(window.location.search);
  if (window.location.pathname === CALLBACK_PATH) {
    // Scrub `code`/`state` (and any `error`) before any sub-resource or analytics script can read them.
    window.history.replaceState(null, '', CALLBACK_PATH);
  }

  let user: Awaited<ReturnType<OidcClient['signinRedirectCallback']>>;
  try {
    user = await oidcClient.signinRedirectCallback();
  } catch {
    throw new LoginError(idpErrorMessage(queryParams));
  }

  if (!user?.access_token) {
    throw new LoginError('Sign-in could not be completed. Please try again.');
  }

  setAccessToken(user.access_token);
  return decodeClaims(user.access_token);
}

/** Translates IdP redirect error codes into the user's language — never the raw protocol string. */
function idpErrorMessage(queryParams: URLSearchParams): string {
  switch (queryParams.get('error')) {
    case 'access_denied':
      return 'Sign-in was cancelled.';
    case 'invalid_grant':
    case 'expired_token':
      return 'The sign-in link expired. Please try again.';
    case 'server_error':
    case 'temporarily_unavailable':
      return 'The sign-in service had an error. Please try again in a moment.';
    default:
      return 'Sign-in could not be completed. Please try again.';
  }
}

/**
 * Pops the preserved pre-redirect route so the user resumes the view they left.
 * Returns once: the stored value is removed. Invalid payloads fall back to `/login` rather than
 * throwing, so a malformed entry degrades to a toast instead of blanking the SPA.
 * @danger Pass the result exclusively to the framework router (`navigate(path)`), never to
 * `window.location.assign` or an `<a href>` — the router keeps resolution same-origin.
 */
export function consumeReturnPath(): string {
  const stored = readSession(RETURN_TO_KEY);
  removeSession(RETURN_TO_KEY);
  return sanitizeReturnPath(stored) ?? '/login';
}

/**
 * Resolves a pending step-up request against the freshly decoded session.
 * Returns the server-issued opaque `StepUpToken`, or `null` when no step-up is pending.
 * @throws {StepUpCancelledError} when the user returned without the elevated `acr`, when the
 * session lapsed during verification, or when the exchange endpoint rejected the session.
 */
export async function resolvePendingStepUp(): Promise<StepUpToken | null> {
  const pending = readPendingStepUp();
  if (pending === undefined) return null;

  // Expiry first: a >15 min MFA challenge is a timeout, and reporting it as an acr mismatch
  // sends the user (and support) down the wrong path.
  const expiresAt = getExpiresAt();
  if (expiresAt === null || Date.now() >= expiresAt) {
    removeSession(PENDING_STEP_UP_KEY);
    throw new StepUpCancelledError('Your session expired during verification. Please try again.', pending.reason);
  }

  const principal = decodeClaims(getAccessToken() ?? '');
  if (principal.mfa_acr !== MFA_STEP_UP_ACR) {
    removeSession(PENDING_STEP_UP_KEY);
    throw new StepUpCancelledError('Step-up verification was cancelled. No changes were made.', pending.reason);
  }

  const token = await exchangeStepUpToken(pending.reason);
  removeSession(PENDING_STEP_UP_KEY);
  return token;
}

async function exchangeStepUpToken(reason: string | null): Promise<StepUpToken> {
  const token = getAccessToken();
  let exchanged: Response;
  try {
    exchanged = await fetchWithTimeout('/api/v1/auth/mfa/step-up', {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        Authorization: `Bearer ${token ?? ''}`,
        'Content-Type': 'application/json',
      },
    });
  } catch {
    throw new StepUpCancelledError('Step-up verification could not be completed. Please try again.', reason);
  }

  if (!exchanged.ok) {
    throw new StepUpCancelledError('Step-up verification could not be completed. Please try again.', reason);
  }

  const issued = readStringField(await readJson(exchanged), 'step_up_token');
  if (issued === null) {
    throw new StepUpCancelledError('Step-up verification could not be completed. Please try again.', reason);
  }

  return issued as StepUpToken;
}

/**
 * Ends the session. Wipes the in-memory token first so a blocked, delayed, or failing IdP redirect
 * can never leave a live bearer token behind; IdP-side termination is best-effort afterwards,
 * which also makes logout idempotent (repeat calls and "no user" rejections are inert).
 */
export async function logout(returnToAfterLogout: string = '/login'): Promise<void> {
  clearTokens();

  const landing = sanitizeReturnPath(returnToAfterLogout) ?? '/login';
  try {
    await oidcClient.signoutRedirect({ post_logout_redirect_uri: `${window.location.origin}${landing}` });
  } catch {
    // In-memory wipe already happened; nothing left to protect and no user-facing failure to report.
  }
}

/**
 * Silent session refresh against the httpOnly refresh cookie. Storage and single-use rotation of
 * the refresh token are entirely server-side; nothing here can read or replay that credential.
 * The cookie must be `HttpOnly; Secure; SameSite=Strict; Path=/api/v1/auth` and the endpoint must
 * ignore any `Authorization` header so the credential stays unambiguous.
 * @returns `true` when a fresh access token was installed. `false` on auth failure (401/400, tokens
 * cleared — the caller routes to `/session-expired`) and on transient failure (timeout, 408/429/5xx,
 * network drop — tokens deliberately kept, so a momentary blip cannot destroy the session).
 */
export async function refreshSession(): Promise<boolean> {
  let response: Response;
  try {
    response = await fetchWithTimeout('/api/v1/auth/token/refresh', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
    });
  } catch {
    return false;
  }

  if (response.ok) {
    const issued = readStringField(await readJson(response), 'access_token');
    if (issued !== null) {
      setAccessToken(issued);
      return true;
    }
  }

  if (response.status === 400 || response.status === 401) {
    clearTokens();
    return false;
  }

  return false;
}

async function readJson(response: Response): Promise<Record<string, unknown> | null> {
  try {
    const body: unknown = await response.json();
    return typeof body === 'object' && body !== null && !Array.isArray(body)
      ? (body as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function readStringField(body: Record<string, unknown> | null, key: string): string | null {
  const value = body?.[key];
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function writeSession(key: string, value: string): void {
  try {
    window.sessionStorage.setItem(key, value);
  } catch {
    // Private-mode / quota failures must not block the redirect itself.
  }
}

function readSession(key: string): string | null {
  try {
    return window.sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function removeSession(key: string): void {
  try {
    window.sessionStorage.removeItem(key);
  } catch {
    // Nothing to recover; the key is non-secret.
  }
}

function readPendingStepUp(): PendingStepUp | undefined {
  const raw = readSession(PENDING_STEP_UP_KEY);
  if (raw === null) return undefined;

  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new Error('malformed pending step-up record');
    }
    const record = parsed as { reason?: unknown; requestedAt?: unknown };
    return {
      reason: typeof record.reason === 'string' ? record.reason : null,
      requestedAt: typeof record.requestedAt === 'string' ? record.requestedAt : '',
    };
  } catch {
    removeSession(PENDING_STEP_UP_KEY);
    return undefined;
  }
}
