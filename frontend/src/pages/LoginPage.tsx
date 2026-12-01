/**
 * PKCE login entry page — the single authentication gate for every persona.
 *
 * Renders no credential fields: identity lives exclusively with the external
 * OIDC IdP (spec §6.10), so the only action here hands the browser to
 * `useAuth().login()` and the authorization-code + PKCE redirect it owns.
 * The interrupted route (captured pre-401 by RedirectContextReplay, or an
 * allowlisted `?return=`) is resolved at click time so backing out never
 * burns the stored context; the authenticated short-circuit replays it for a
 * user who re-lands here already signed in.
 *
 * @security The `?error=` code is looked up in a static allowlist and the raw
 * value is never rendered or stored (CWE-79); the return path passes
 * `isValidInAppPath` before it reaches the router or the OIDC layer, and the
 * router alone performs navigation (CWE-601); error-region ids are
 * compile-time constants (no ARIA injection); the single-invocation ref keeps
 * two PKCE exchanges from racing.
 */

import { useEffect, useRef, useState } from 'react';
import type { CSSProperties, ReactElement } from 'react';
import { Navigate, useSearchParams } from 'react-router-dom';

import { useAuth } from '../auth/AuthProvider';
import { consumeRedirectContext, isValidInAppPath } from '../auth/RedirectContextReplay';
import { Button } from '../components/ui/Button';
import { describeError, type ErrorCopy } from '../utils/errorCopy';

const PRODUCT_NAME = 'Financial Report Generation';

/**
 * Static allowlist for the OIDC callback's `?error=` codes. The raw query
 * value selects an entry here or renders nothing — it is never interpolated
 * into the DOM, an aria attribute, or storage.
 */
const LOGIN_ERROR_COPY: Record<string, ErrorCopy> = {
  idp_unavailable: {
    title: 'Sign-in is temporarily unavailable',
    detail:
      "Your organization's identity provider is temporarily unavailable. Your active sessions remain unaffected. Please try again in a few minutes.",
    nextSteps: ['Try again in a few minutes.', 'If this persists, contact IT Support.'],
    retryable: true,
  },
  access_denied: {
    title: "You don't have permission to access this application",
    detail: 'Your account was not granted access to this application.',
    nextSteps: [
      'Contact your Application Administrator to request access.',
      'If you were just granted access, try signing in again.',
    ],
    retryable: false,
  },
  // Canonical "session expired" copy lives in errorCopy.ts — reuse it so the
  // wording never drifts from the 401 path.
  session_expired: describeError({ status: 401 }),
  server_error: {
    title: 'The sign-in service had an error',
    detail: 'The sign-in service had an error. Please try again in a moment.',
    nextSteps: ['Try again in a few minutes.'],
    retryable: true,
  },
  callback_error: {
    title: 'Sign-in could not be completed',
    detail: "The sign-in step didn't finish. Nothing was changed — please try again.",
    nextSteps: ['Try signing in again.', 'If this persists, contact IT Support.'],
    retryable: true,
  },
};

/** Safe fallback for any unmapped code; the raw value stays out of the DOM. */
const GENERIC_LOGIN_ERROR: ErrorCopy = {
  title: 'Sign-in could not be completed',
  detail: 'Please try again. If the problem persists, contact IT Support.',
  nextSteps: ['Try signing in again.', 'If this persists, contact IT Support.'],
  retryable: true,
};

const ERROR_REGION_ID = 'login-error-region';
const AUTH_STATUS_ID = 'login-auth-status';

const PAGE_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-sunken, #F3F4F6)',
  boxSizing: 'border-box',
  display: 'flex',
  fontFamily: 'var(--font-sans)',
  justifyContent: 'center',
  minHeight: '100dvh',
  padding: 'var(--space-6) var(--space-4)',
};

// Fixed min-height reserves the error-banner slot so its appearance does not
// shift the button (CLS), and the card never collapses during the auth boot.
const CARD_STYLE: CSSProperties = {
  alignItems: 'stretch',
  background: 'var(--color-surface-raised, #FFFFFF)',
  boxShadow: 'var(--shadow-md, 0 4px 12px rgba(0, 0, 0, 0.08))',
  borderRadius: 'var(--radius-lg, 12px)',
  boxSizing: 'border-box',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-6)',
  maxWidth: '420px',
  minHeight: '320px',
  padding: 'clamp(var(--space-6), 4vw, var(--space-8))',
  width: '100%',
};

const IDENTITY_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontSize: 'var(--text-3xl, 30px)',
  fontWeight: 'var(--font-bold, 700)',
  letterSpacing: '-0.01em',
  lineHeight: 'var(--leading-tight, 1.25)',
  margin: '0 0 var(--space-3)',
};

const VALUE_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-base)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 0,
  maxWidth: '36ch',
};

// Semantic hue lives in the left bar and icon only; the text keeps --color-ink
// so contrast never depends on the tinted background.
const ERROR_REGION_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken, #F3F4F6)',
  borderLeft: '3px solid var(--color-danger)',
  borderRadius: 'var(--radius-md, 8px)',
  color: 'var(--color-ink)',
  display: 'flex',
  gap: 'var(--space-3)',
  padding: 'var(--space-3) var(--space-4)',
};

const ERROR_TITLE_STYLE: CSSProperties = {
  fontSize: 'var(--text-base)',
  fontWeight: 'var(--font-semibold)',
  lineHeight: 'var(--leading-tight, 1.25)',
  margin: 0,
};

const ERROR_DETAIL_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 'var(--space-1) 0 0',
  whiteSpace: 'pre-line',
};

const ERROR_STEPS_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 'var(--space-2) 0 0',
  paddingLeft: 'var(--space-4)',
};

const HELP_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal, 1.5)',
  margin: 0,
  textAlign: 'center',
};

/** Maps the OIDC callback `?error=` code to allowlisted copy; null when no error param. */
function resolveLoginError(rawCode: string | null): ErrorCopy | null {
  if (rawCode === null) return null;
  return Object.prototype.hasOwnProperty.call(LOGIN_ERROR_COPY, rawCode)
    ? LOGIN_ERROR_COPY[rawCode]
    : GENERIC_LOGIN_ERROR;
}

function WarningIcon(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      color="var(--color-danger)"
      focusable="false"
      height="20"
      viewBox="0 0 24 24"
      width="20"
    >
      <path
        d="M12 3.5 22 20H2L12 3.5Z"
        fill="none"
        stroke="currentColor"
        strokeLinejoin="round"
        strokeWidth="2"
      />
      <path d="M12 10v4.5" stroke="currentColor" strokeLinecap="round" strokeWidth="2" />
      <circle cx="12" cy="17.5" fill="currentColor" r="1.25" />
    </svg>
  );
}

/** Sign-in entry point: one primary action that starts the OIDC PKCE redirect. */
export default function LoginPage(): ReactElement {
  const { isAuthenticated, isLoading, login, user } = useAuth();
  const [searchParams] = useSearchParams();

  const [destination, setDestination] = useState('/');
  const [redirecting, setRedirecting] = useState(false);

  const redirectStartedRef = useRef(false);
  const bootResolvedRef = useRef(false);
  const destinationResolvedRef = useRef(false);
  const actionRef = useRef<HTMLDivElement | null>(null);

  const rawErrorCode = searchParams.get('error');
  const errorCopy = resolveLoginError(rawErrorCode);

  useEffect(() => {
    const previous = document.title;
    document.title = `Sign in — ${PRODUCT_NAME}`;
    return () => {
      document.title = previous;
    };
  }, []);

  // A user who lands here already authenticated (e.g. a stale /login link)
  // replays the stored context with real roles — consume-once means this is
  // the last moment the privileged-path gate can pass.
  useEffect(() => {
    if (!isAuthenticated || destinationResolvedRef.current) return;
    destinationResolvedRef.current = true;

    const rawReturn = searchParams.get('return');
    if (typeof rawReturn === 'string' && isValidInAppPath(rawReturn)) {
      setDestination(rawReturn);
      return;
    }
    const context = consumeRedirectContext(user?.roles);
    if (context !== null && isValidInAppPath(context.path)) {
      setDestination(context.path);
    }
  }, [isAuthenticated, searchParams, user?.roles]);

  useEffect(() => {
    if (!isLoading) bootResolvedRef.current = true;
  }, [isLoading]);

  useEffect(() => {
    // beginLogin failed before navigating: AuthProvider cleared its pending
    // flag, so reopen the retry path instead of stranding the user on a
    // spinner (no dead-end state).
    if (redirecting && bootResolvedRef.current && !isLoading) {
      redirectStartedRef.current = false;
      setRedirecting(false);
    }
  }, [redirecting, isLoading]);

  // Initial focus on the single action for keyboard and screen-reader users.
  // Button does not forward a ref, so focus its element through the wrapper;
  // the query stays scoped to the ref node — no `document` access.
  useEffect(() => {
    if (isAuthenticated || isLoading) return;
    actionRef.current?.querySelector('button')?.focus();
  }, [isAuthenticated, isLoading]);

  const handleSignIn = (): void => {
    // Two parallel PKCE exchanges would race conflicting verifiers; a click
    // after the first is in flight (or the page is mid-navigation) is inert.
    if (redirectStartedRef.current) return;
    redirectStartedRef.current = true;
    // Set before login() so the <100ms state change lands even though the
    // redirect itself is a full-page navigation at network speed.
    setRedirecting(true);

    const rawReturn = searchParams.get('return');
    if (typeof rawReturn === 'string' && isValidInAppPath(rawReturn)) {
      login(rawReturn);
      return;
    }
    const context = consumeRedirectContext(user?.roles);
    login(context !== null && isValidInAppPath(context.path) ? context.path : undefined);
  };

  if (isAuthenticated) {
    return <Navigate replace to={destination} />;
  }

  const booting = isLoading && !redirecting;
  const describedBy =
    [booting ? AUTH_STATUS_ID : null, errorCopy !== null ? ERROR_REGION_ID : null]
      .filter((id): id is string => id !== null)
      .join(' ') || undefined;

  return (
    <main style={PAGE_STYLE}>
      <section aria-labelledby="login-title" style={CARD_STYLE}>
        <div>
          <h1 id="login-title" style={IDENTITY_STYLE}>
            {PRODUCT_NAME}
          </h1>
          <p style={VALUE_STYLE}>Generate, review, and export financial reports in minutes.</p>
        </div>

        {errorCopy !== null && (
          <div aria-live="polite" id={ERROR_REGION_ID} role="status" style={ERROR_REGION_STYLE}>
            <WarningIcon />
            <div>
              <p style={ERROR_TITLE_STYLE}>{errorCopy.title}</p>
              <p style={ERROR_DETAIL_STYLE}>{errorCopy.detail}</p>
              <ul style={ERROR_STEPS_STYLE}>
                {errorCopy.nextSteps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ul>
            </div>
          </div>
        )}

        <div ref={actionRef}>
          <Button
            block
            variant="primary"
            size="lg"
            loading={redirecting}
            disabled={booting}
            aria-describedby={describedBy}
            onClick={handleSignIn}
          >
            {redirecting ? 'Signing in…' : 'Sign in'}
          </Button>
        </div>

        {booting && (
          <p id={AUTH_STATUS_ID} role="status" style={HELP_STYLE}>
            Checking your session…
          </p>
        )}

        <p style={HELP_STYLE}>
          You'll be redirected to your organization's sign-in page. Trouble signing in? Contact IT
          Support.
        </p>
      </section>
    </main>
  );
}
