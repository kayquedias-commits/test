/**
 * MFA step-up challenge hook gating privileged actions (role changes, data-source
 * credential edits, report deletions).
 *
 * The OIDC step-up is a full-page redirect into IdP-owned UI, so the challenge is bridged
 * across the page reload: `requireStepUp` parks its promise in a module-level singleton
 * (outside React, survives remounts within the page life), `beginLogin(..., {mfa:true})`
 * persists the non-secret `auth.pendingStepUp` marker, and on re-boot `AuthProvider` feeds
 * the token obtained from `resolvePendingStepUp()` back through `useMfaStepUp.deliver(token)`.
 * In the pre-redirect page life the returned promise is intentionally never settled — the
 * browser navigates away.
 *
 * @security
 * - The opaque `StepUpToken` lives only in the promise's resolution channel. It must never
 *   be written to sessionStorage, localStorage, Zustand, URL params, `console.log`, or error
 *   serializers — pass it per-request to the privileged mutation and nowhere else.
 * - The `mfaAcr` fast-path check is a client-side convenience short-circuit only; the
 *   middleware re-validates `acr`/token server-side on every privileged endpoint. On 401/403
 *   from the privileged mutation, re-invoke `requireStepUp`. After a network failure that may
 *   have already transmitted the token, never reuse it — obtain a fresh one (single-use
 *   server-side).
 * - `reason` and error strings are plain text. Consumers must render them exclusively through
 *   framework-native text nodes (`{value}` in JSX); never `innerHTML` /
 *   `dangerouslySetInnerHTML` / `setAttribute` with raw strings.
 *
 * Caller contract: call `requireStepUp` inside the mutation's `mutationFn` so a rejection
 * aborts before any privileged request is issued. Bind `isChallenging` to a `role="status"`
 * / `aria-busy` region (it flips synchronously, in the caller's task, before any await),
 * keep a Cancel affordance wired to `useMfaStepUp.cancelPending()` available until the
 * redirect fires, and never auto-retry on `StepUpInProgressError` — show "A security check
 * is already running" instead. Do not render the token in any component.
 */
import { useCallback, useSyncExternalStore } from 'react';

import { beginLogin, resolvePendingStepUp, MFA_STEP_UP_ACR, StepUpCancelledError } from './oidc';
import { useSessionStore } from '../app/store/sessionSlice';
import type { StepUpToken } from '../types/auth';

/**
 * Hook-local error for exchange/initiation failures. Defined here because no shared
 * `ApiError` is exported by the auth-seam modules; only `userMessage` is safe to render —
 * raw error detail is deliberately never retained.
 */
export class ApiError extends Error {
  readonly status: number | null;
  readonly correlationId: string | null;
  readonly userMessage: string;

  constructor(userMessage: string, status: number | null = null, correlationId: string | null = null) {
    super(userMessage);
    this.name = 'ApiError';
    this.status = status;
    this.correlationId = correlationId;
    this.userMessage = userMessage;
  }
}

/** Second concurrent `requireStepUp` while a challenge is already pending. Not a cancel — the first challenge is untouched. */
export class StepUpInProgressError extends Error {
  constructor() {
    super('A security verification is already running. Please complete or cancel it first.');
    this.name = 'StepUpInProgress';
  }
}

/** Programming error: a step-up prompt with no explanation is degenerate UX. */
export class InvariantError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvariantError';
  }
}

export type StepUpError = StepUpCancelledError | ApiError;

export interface UseMfaStepUpResult {
  /** Resolves with the single-use token; rejects with {@link StepUpError} | {@link StepUpInProgressError} | {@link InvariantError}. */
  requireStepUp(reason: string): Promise<StepUpToken>;
  isChallenging: boolean;
  error: StepUpError | null;
}

// Must match oidc.ts's schema-validated `auth.pendingStepUp` reader exactly: { reason, requestedAt }.
// The value is non-secret by design; never add tokens, claims, or PII.
const PENDING_STEP_UP_KEY = 'auth.pendingStepUp';

// Server validates the reason at <= 256 chars; truncating client-side avoids a rejected exchange.
const MAX_REASON_LENGTH = 256;

interface PendingChallenge {
  reason: string;
  resolve: (token: StepUpToken) => void;
  reject: (error: Error) => void;
}

// Module-level (outside React): survives component remounts for the whole page life, which is
// what lets a challenge launched deep inside an admin screen resolve after the redirect round-trip.
let pending: PendingChallenge | null = null;

interface ChallengeSnapshot {
  isChallenging: boolean;
  error: StepUpError | null;
}

// Identity changes only when state changes — the stable reference is the useSyncExternalStore contract.
let snapshot: ChallengeSnapshot = { isChallenging: false, error: null };

const listeners = new Set<() => void>();

function setSnapshot(next: ChallengeSnapshot): void {
  snapshot = next;
  listeners.forEach((listener) => listener());
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  // Unsubscribe on unmount is the leak control; the set is intentionally not bulk-cleared on
  // resolve/cancel because sibling hook instances must keep receiving later state changes.
  return () => {
    listeners.delete(listener);
  };
}

function getSnapshot(): ChallengeSnapshot {
  return snapshot;
}

function writePendingStepUpMarker(reason: string): void {
  try {
    window.sessionStorage.setItem(
      PENDING_STEP_UP_KEY,
      JSON.stringify({ reason, requestedAt: new Date().toISOString() }),
    );
  } catch {
    // Private-mode / quota failure degrades to a "no pending step-up" outcome, never a throw.
  }
}

function clearPendingStepUpMarker(): void {
  try {
    window.sessionStorage.removeItem(PENDING_STEP_UP_KEY);
  } catch {
    // Nothing to recover; the key is non-secret.
  }
}

function toStepUpError(error: unknown, fallbackMessage: string): StepUpError {
  if (error instanceof StepUpCancelledError || error instanceof ApiError) {
    return error;
  }
  return new ApiError(fallbackMessage);
}

/**
 * Fast path: the session already satisfies step-up, so no redirect occurs. Writes the pending
 * marker and drives `resolvePendingStepUp`, which is the module's single exchange channel
 * (`POST /api/v1/auth/mfa/step-up` with the Bearer header).
 */
async function exchangeWithinSession(reason: string): Promise<StepUpToken> {
  setSnapshot({ isChallenging: true, error: null });
  try {
    writePendingStepUpMarker(reason);
    const token = await resolvePendingStepUp();
    if (token === null) {
      // Marker consumed mid-flight (e.g. a parallel tab); the confirmation did not happen.
      throw new ApiError(
        'Security verification completed but the confirmation failed. Please try again or contact IT Support.',
      );
    }
    // sessionSlice writer contract: useMfaStepUp is the sanctioned setMfaAcr writer on step-up success.
    useSessionStore.getState().setMfaAcr(MFA_STEP_UP_ACR);
    setSnapshot({ isChallenging: false, error: null });
    return token;
  } catch (error) {
    const mapped = toStepUpError(error, 'Security verification could not be completed. Please try again.');
    setSnapshot({ isChallenging: false, error: mapped });
    throw mapped;
  }
}

async function launchIdpRedirect(challenge: PendingChallenge): Promise<void> {
  try {
    // pathname only: query/hash could carry token-bearing params from a previous redirect.
    // `beginLogin` owns state/nonce/PKCE, the return-path sanitizer, and the pending marker write.
    await beginLogin(window.location.pathname, { mfa: true, reason: challenge.reason });
    // On success the browser leaves for the IdP; the challenge promise stays unsettled by design.
  } catch {
    if (pending !== challenge) return;
    pending = null;
    clearPendingStepUpMarker();
    const error = new ApiError('Security verification could not be started. Please try again.');
    setSnapshot({ isChallenging: false, error });
    challenge.reject(error);
  }
}

/**
 * Challenges the user for a second factor before a privileged action proceeds.
 *
 * Cold path: registers the pending challenge, flips `isChallenging` synchronously (same task as
 * the caller, before any await, so the consuming button paints its spinner immediately), then
 * redirects to the IdP. The returned promise settles only after the redirect round-trip, via
 * {@link deliver} or {@link cancelPending}.
 *
 * @throws {InvariantError} if `reason` is empty.
 * @throws {StepUpInProgressError} if another challenge is already pending.
 * @throws {StepUpCancelledError} if the user returns without the elevated `acr` or the session lapses.
 * @throws {ApiError} on exchange or challenge-initiation failure.
 */
function requireStepUp(reason: string): Promise<StepUpToken> {
  if (typeof reason !== 'string' || reason.trim().length === 0) {
    throw new InvariantError('requireStepUp requires a non-empty, human-readable reason (e.g. "Change role assignment").');
  }
  const boundedReason = reason.trim().slice(0, MAX_REASON_LENGTH);

  if (useSessionStore.getState().mfaAcr === MFA_STEP_UP_ACR) {
    return exchangeWithinSession(boundedReason);
  }

  // Synchronous check-and-set: exactly one challenge at a time; no state change for the loser.
  if (pending !== null) {
    return Promise.reject(new StepUpInProgressError());
  }

  let challenge: PendingChallenge | undefined;
  const promise = new Promise<StepUpToken>((resolve, reject) => {
    // The executor runs synchronously, so registration precedes any observable await.
    challenge = { reason: boundedReason, resolve, reject };
    pending = challenge;
  });

  setSnapshot({ isChallenging: true, error: null });
  void launchIdpRedirect(challenge as PendingChallenge);
  return promise;
}

/**
 * Resolves the pending challenge with the server-issued token. Called by `AuthProvider` after
 * `completeLogin` + `resolvePendingStepUp()` on the callback route.
 */
function deliver(token: StepUpToken): void {
  const active = pending;
  pending = null;
  if (active === null) {
    // Stray token with no waiting promise (e.g. manual callback revisit): discard, never store.
    return;
  }
  clearPendingStepUpMarker(); // normally already consumed by resolvePendingStepUp; idempotent.
  useSessionStore.getState().setMfaAcr(MFA_STEP_UP_ACR);
  setSnapshot({ isChallenging: false, error: null });
  active.resolve(token);
}

/**
 * Rejects the pending challenge — user-dismissed prompt, or `AuthProvider` propagating the
 * `StepUpCancelledError` thrown when the user returns without the elevated `acr` (including the
 * session-expiry variant; distinguish by checking `error instanceof StepUpCancelledError`).
 * Always clears the `auth.pendingStepUp` marker so a stale reason cannot re-arm on a later boot.
 */
function cancelPending(error?: StepUpCancelledError): void {
  const active = pending;
  pending = null;
  clearPendingStepUpMarker();

  if (active === null && error === undefined) {
    setSnapshot({ isChallenging: false, error: null });
    return;
  }

  const cancellation =
    error ??
    new StepUpCancelledError('Step-up verification was cancelled. No changes were made.', active?.reason ?? null);
  setSnapshot({ isChallenging: false, error: cancellation });
  active?.reject(cancellation);
}

/**
 * Subscribe to step-up challenge state. Unmounting never cancels the pending promise — a
 * remount inside the same page life (route change, Suspense boundary) must keep the challenge,
 * which is why there is no cleanup-cancel here.
 */
function useMfaStepUpImpl(): UseMfaStepUpResult {
  const state = useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
  const request = useCallback((reason: string) => requireStepUp(reason), []);

  return { requireStepUp: request, isChallenging: state.isChallenging, error: state.error };
}

/** Lifecycle methods for the AuthProvider only — deliberately kept off the hook return so consumers cannot resolve/cancel challenges. */
export const useMfaStepUp = Object.assign(useMfaStepUpImpl, {
  deliver,
  cancelPending,
});
