/**
 * Session-timeout / expired-token landing page, routed at /session-expired.
 *
 * Reached by the apiClient 401 handler and by AuthProvider expiry detection.
 * It states plainly what happened, that no partial artifact was saved, and
 * offers one-click resumption with the in-progress draft restored. Nothing
 * here touches the network: the draft restore is a synchronous sessionStorage
 * read, and it is non-destructive — the draft is cleared downstream, only
 * after successful re-authentication.
 *
 * @security `?returnTo=` is never rendered and never used as a link target;
 * it is validated and passed to login() only (CWE-601). Only static copy
 * reaches the DOM — no parameter-store field, entity name, or financial value
 * is interpolated anywhere in this template (CWE-79).
 */

import { useEffect, useRef, useState } from 'react';
import type { CSSProperties, ReactElement } from 'react';
import { Link, useSearchParams } from 'react-router-dom';

import { useReportParametersStore, type RestoreResult } from '../app/store/reportParametersSlice';
import { useAuth } from '../auth/AuthProvider';
import { Button } from '../components/ui/Button';

const MAX_RETURN_PATH_CHARS = 2048;
const SCHEME_TRICKERY = /(javascript|data|blob|vbscript):/i;

/** Fail-closed relative-path check before login dispatch (CWE-601); anything else resumes at home. */
function safeReturnTo(raw: string | null): string {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > MAX_RETURN_PATH_CHARS) return '/';
  if (!raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/\\')) return '/';
  if (raw.includes('://') || raw.includes('..') || raw.includes('\\')) return '/';
  if (SCHEME_TRICKERY.test(raw)) return '/';
  // Never resume into the auth screens themselves — that is a redirect cycle.
  if (raw.startsWith('/session-expired') || raw.startsWith('/login')) return '/';
  if (!/^\/[A-Za-z0-9\-_/.?=&~#%@]*$/.test(raw)) return '/';
  return raw;
}

function prefersReducedMotion(): boolean {
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

// Static copy only — the "no incomplete report was saved" assurance and the
// three restore outcomes are regression-guarded strings, never derived from state.
const RESTORE_COPY: Record<RestoreResult, string> = {
  restored: 'Your unsent report parameters were restored.',
  corrupt: 'Your previous draft was invalid and was discarded — you can start a new one.',
  empty: 'No in-progress report was found — you can start a new one.',
};

const PAGE_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-sunken)',
  boxSizing: 'border-box',
  display: 'flex',
  fontFamily: 'var(--font-sans)',
  justifyContent: 'center',
  minHeight: '100vh',
  padding: 'var(--space-8) var(--space-4)',
};

const CARD_STYLE: CSSProperties = {
  background: 'var(--color-surface)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-lg)',
  boxShadow: 'var(--shadow-md)',
  boxSizing: 'border-box',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-3)',
  maxWidth: 560,
  padding: 'var(--space-8)',
  width: '100%',
};

// Soft hourglass "pause" symbol: no red, no warning triangle — this is a
// recovery, not a violation (Norman, visceral level).
const GLYPH_STYLE: CSSProperties = {
  alignItems: 'center',
  background: '#EFF6FF', // no soft-primary token in tokens.css; tint carries no meaning alone
  borderRadius: 'var(--radius-full)',
  color: 'var(--color-primary)',
  display: 'flex',
  height: 'var(--space-12)',
  justifyContent: 'center',
  marginBottom: 'var(--space-1)',
  width: 'var(--space-12)',
};

const TITLE_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontSize: 'var(--text-2xl)',
  fontWeight: 'var(--font-bold)',
  letterSpacing: '-0.01em',
  lineHeight: 'var(--leading-tight)',
  margin: 0,
  maxWidth: '32ch',
};

const BODY_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-lg)',
  fontWeight: 'var(--font-normal)',
  lineHeight: 'var(--leading-relaxed)',
  margin: 0,
  maxWidth: 'var(--line-length)',
  overflowWrap: 'break-word',
};

const STATUS_BASE_STYLE: CSSProperties = {
  alignItems: 'flex-start',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-md)',
  display: 'flex',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-medium)',
  gap: 'var(--space-2)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  minHeight: '40px', // reserves the block's height so the CTA row never shifts (CLS)
  padding: 'var(--space-3) var(--space-4)',
};

const STATUS_RESTORED_STYLE: CSSProperties = {
  ...STATUS_BASE_STYLE,
  background: '#F0FDF4', // success-50 tint has no token; icon + text carry the meaning, not color alone
  borderColor: 'var(--color-success)',
  color: 'var(--color-success)',
};

const STATUS_NEUTRAL_STYLE: CSSProperties = {
  ...STATUS_BASE_STYLE,
  background: 'var(--color-surface-sunken)',
  color: 'var(--color-ink-muted)',
};

const ACTIONS_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-3)',
  marginTop: 'var(--space-3)',
};

const SECONDARY_ROW_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-4) var(--space-6)',
  marginTop: 'var(--space-1)',
};

const PLAIN_LINK_STYLE: CSSProperties = {
  alignItems: 'center',
  color: 'var(--color-primary)',
  display: 'inline-flex',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-medium)',
  minHeight: 'var(--touch-target)',
  textDecoration: 'underline',
  textUnderlineOffset: '2px',
  transition: 'color var(--transition-fast)',
};

const CLOSING_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
};

export function SessionExpiredPage(): ReactElement {
  const { login } = useAuth();
  const [searchParams] = useSearchParams();

  // Computed once at first render: the synchronous sessionStorage read resolves
  // the status before paint, so there is no flash of a neutral state and no CLS.
  const [returnTo] = useState(() => safeReturnTo(searchParams.get('returnTo')));
  const [restoreResult] = useState(() => useReportParametersStore.getState().restore());
  const [signInPending, setSignInPending] = useState(false);
  const [reducedMotion] = useState(prefersReducedMotion);
  const [entered, setEntered] = useState(reducedMotion);
  const headingRef = useRef<HTMLHeadingElement | null>(null);
  const didMountRef = useRef(false);

  useEffect(() => {
    if (didMountRef.current) return;
    didMountRef.current = true;
    document.title = 'Session Expired — Financial Reports';
    // Screen-reader users hear the reassurance first, then Tab to the CTA.
    headingRef.current?.focus();
  }, []);

  useEffect(() => {
    if (reducedMotion) return undefined;
    const frame = window.requestAnimationFrame(() => setEntered(true));
    return () => window.cancelAnimationFrame(frame);
  }, [reducedMotion]);

  const handleSignIn = (): void => {
    if (signInPending) return;
    // Set before login() dispatches: the spinner must land within 100ms (Doherty).
    setSignInPending(true);
    login(returnTo);
  };

  const restored = restoreResult === 'restored';
  const cardStyle: CSSProperties = {
    ...CARD_STYLE,
    opacity: entered ? 1 : 0,
    transform: entered ? 'none' : 'translateY(8px)',
    transition: reducedMotion ? 'none' : 'opacity var(--transition-base), transform var(--transition-base)',
  };
  const statusStyle: CSSProperties = restored
    ? {
        ...STATUS_RESTORED_STYLE,
        opacity: entered ? 1 : 0,
        transform: entered ? 'none' : 'translateY(4px)',
        transition: reducedMotion ? 'none' : 'opacity var(--transition-slow), transform var(--transition-slow)',
      }
    : STATUS_NEUTRAL_STYLE;

  return (
    <main style={PAGE_STYLE}>
      <section aria-describedby="se-desc" aria-labelledby="se-title" style={cardStyle}>
        <span aria-hidden="true" style={GLYPH_STYLE}>
          <svg aria-hidden="true" focusable="false" height={24} viewBox="0 0 24 24" width={24}>
            <path
              d="M6 3h12M6 21h12M7 3v3.5L12 12l5-5.5V3M7 21v-3.5L12 12l5 5.5V21"
              fill="none"
              stroke="currentColor"
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeWidth={2}
            />
          </svg>
        </span>

        <h1 id="se-title" ref={headingRef} style={TITLE_STYLE} tabIndex={-1}>
          Your session expired
        </h1>

        <p id="se-desc" style={BODY_STYLE}>
          For your security, you were signed out. Any report generation in progress was cancelled — no
          incomplete report was saved.
        </p>

        <p aria-atomic="true" aria-live="polite" role="status" style={statusStyle}>
          {restored ? (
            <svg aria-hidden="true" focusable="false" height={16} viewBox="0 0 24 24" width={16}>
              <circle cx="12" cy="12" fill="none" r="9" stroke="currentColor" strokeWidth={2} />
              <path
                d="M8 12.5l2.5 2.5L16 9.5"
                fill="none"
                stroke="currentColor"
                strokeLinecap="round"
                strokeLinejoin="round"
                strokeWidth={2}
              />
            </svg>
          ) : (
            <svg aria-hidden="true" focusable="false" height={16} viewBox="0 0 24 24" width={16}>
              <circle cx="12" cy="12" fill="none" r="9" stroke="currentColor" strokeWidth={2} />
              <path d="M12 11v5" fill="none" stroke="currentColor" strokeLinecap="round" strokeWidth={2} />
              <circle cx="12" cy="7.75" fill="currentColor" r="1.25" />
            </svg>
          )}
          <span>{RESTORE_COPY[restoreResult]}</span>
        </p>

        <div style={ACTIONS_STYLE}>
          <Button block loading={signInPending} onClick={handleSignIn} size="lg" variant="primary">
            Sign in again
          </Button>
        </div>

        <div style={SECONDARY_ROW_STYLE}>
          <Link style={PLAIN_LINK_STYLE} to="/history">
            View recent reports
          </Link>
          <Link style={PLAIN_LINK_STYLE} to="/">
            Go to home
          </Link>
        </div>

        <p style={CLOSING_STYLE}>You'll return to exactly where you left off.</p>
      </section>
    </main>
  );
}

export default SessionExpiredPage;
