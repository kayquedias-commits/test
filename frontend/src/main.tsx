/**
 * Application bootstrap — the single composition seam.
 *
 * Loads the style layer (tokens before global, so every custom property is
 * resolved before a rule consumes it), constructs the server-state cache, wraps
 * the tree in the root fault boundary, and installs the unhandled-rejection
 * safety net. `App` owns auth, the shell, the toast host and routing; the
 * providers stay above it so a route-level crash cannot take the live region or
 * the design system down with it.
 *
 * SECURITY CONTRACT: reads no credential material (no cookie, storage or token
 * access), renders no server-supplied text, and surfaces failures only through
 * `describeError` copy plus opaque correlation identifiers.
 */

import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

import './styles/tokens.css';
import './styles/global.css';

import App from './App';
import ErrorBoundary from './components/ui/ErrorBoundary';
import { toastBus } from './components/ui/Toast';
import { describeError } from './utils/errorCopy';

/** Repeat failures of the same shape inside this window collapse into one toast. */
const REJECTION_DEDUPE_MS = 2000;

/** Opaque tokens only (UUIDv4/ULID); anything else is dropped, never displayed. */
const CORRELATION_ID_PATTERN = /^[A-Za-z0-9_-]{8,64}$/;

/** Server error codes are SCREAMING_SNAKE; anything else is not safe to echo. */
const DISPLAYABLE_CODE_PATTERN = /^[A-Z][A-Z0-9_]{1,63}$/;

/** Structural read of an HTTP status off an unknown thrown value. */
function statusOf(error: unknown): number | undefined {
  if (typeof error !== 'object' || error === null) {
    return undefined;
  }
  const raw = (error as { status?: unknown }).status;
  return typeof raw === 'number' && Number.isFinite(raw) ? raw : undefined;
}

/**
 * Reads one allow-listed scalar off a rejection reason. `message`, `detail`,
 * `stack` and `cause` are untrusted and may carry figures or credentials, so
 * they are never read; a value only survives if it matches `pattern`.
 */
function readSafeField(
  reason: unknown,
  keys: readonly string[],
  pattern: RegExp,
): string | undefined {
  if (typeof reason !== 'object' || reason === null) {
    return undefined;
  }
  const source = reason as Record<string, unknown>;
  for (const key of keys) {
    const value = source[key];
    if (typeof value === 'string' && pattern.test(value)) {
      return value;
    }
  }
  return undefined;
}

/**
 * Session-scoped triage handle for the §8.1 correlation contract. Per-request
 * `X-Request-ID` values are produced inside the API client; this one exists only
 * so a client-side failure with no server id still carries something triageable.
 */
function createSessionCorrelationId(): string {
  const source = globalThis.crypto as (Crypto & { randomUUID?: () => string }) | undefined;
  return typeof source?.randomUUID === 'function' ? source.randomUUID() : 'client-unknown';
}

/** Module-local, never published on `window` and never used as an idempotency key. */
const sessionCorrelationId: string = createSessionCorrelationId();

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      // 401/403 are never retried: the client interceptor's re-auth redirect owns
      // them, and replaying a doomed request twice burns rate-limit budget while
      // writing failed-request rows into the backend audit trail.
      retry: (failureCount: number, error: unknown): boolean => {
        const status = statusOf(error);
        if (status === 401 || status === 403) {
          return false;
        }
        return failureCount < 2;
      },
      staleTime: 60_000,
      // Refetching on focus would jitter figures the reader is comparing, and would
      // fire a 401 the instant focus returns from an auth redirect.
      refetchOnWindowFocus: false,
    },
    // A generation POST is never replayed silently — only the user re-submits.
    mutations: { retry: 0 },
  },
});

let lastRejectionSignature = '';
let lastRejectionAt = 0;

/**
 * Turns a rejection no caller handled into an error toast, so a background
 * failure is never silently swallowed. The signature used for de-duplication is
 * built from status and error code alone — never from message text, which can
 * carry financial values.
 */
function onUnhandledRejection(event: PromiseRejectionEvent): void {
  const reason: unknown = event.reason;
  const status = statusOf(reason);
  const errorCode = readSafeField(reason, ['errorCode', 'error_code'], DISPLAYABLE_CODE_PATTERN);
  const correlationId = readSafeField(
    reason,
    ['correlationId', 'correlation_id'],
    CORRELATION_ID_PATTERN,
  );

  const signature = `${status ?? 'none'}|${errorCode ?? 'none'}`;
  const now = Date.now();
  if (signature === lastRejectionSignature && now - lastRejectionAt < REJECTION_DEDUPE_MS) {
    lastRejectionAt = now;
    event.preventDefault();
    return;
  }
  lastRejectionSignature = signature;
  lastRejectionAt = now;

  const copy = describeError(reason);
  // `describeError` appends the server reference itself when the reason carries
  // one; only server-less failures need the session handle added.
  const description =
    correlationId === undefined
      ? `${copy.detail}\nReference: ${sessionCorrelationId}`
      : copy.detail;

  try {
    toastBus.push({ tone: 'error', title: copy.title, description });
  } catch {
    // The copy is static and the tone a literal, so a throw here is a programming
    // error. It stays unreported rather than risk echoing the reason into a log.
  }

  // Marks the rejection handled, keeping the raw reason out of the console.
  event.preventDefault();
}

window.addEventListener('unhandledrejection', onUnhandledRejection);

const rootElement = document.getElementById('root');
if (rootElement === null) {
  throw new Error('Missing #root mount node — check index.html');
}

createRoot(rootElement).render(
  <StrictMode>
    <ErrorBoundary label="application" scope="root">
      <QueryClientProvider client={queryClient}>
        <App />
      </QueryClientProvider>
    </ErrorBoundary>
  </StrictMode>,
);
