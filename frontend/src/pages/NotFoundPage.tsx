import { useEffect, useRef } from 'react';
import type { CSSProperties, ReactElement } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { Button } from '../components/ui/Button';

// Layout blowout guard: pathological bookmark lengths must not stretch the page.
const MAX_DISPLAY_PATH_LENGTH = 200;

const MAIN_STYLE: CSSProperties = {
  boxSizing: 'border-box',
  fontFamily: 'var(--font-sans)',
  padding: 'var(--space-6)',
};

const SECTION_STYLE: CSSProperties = {
  alignItems: 'flex-start',
  background: 'var(--color-surface)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-lg)',
  boxShadow: 'var(--shadow-sm)',
  boxSizing: 'border-box',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-6)',
  marginInline: 'auto',
  maxWidth: '640px',
  padding: 'var(--space-12) var(--space-8)',
  width: '100%',
};

const HEADING_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontSize: 'var(--text-3xl)',
  fontWeight: 'var(--font-bold)',
  lineHeight: 'var(--leading-tight)',
  margin: 0,
};

const BODY_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-base)',
  fontWeight: 'var(--font-normal)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  maxWidth: 'var(--line-length)',
};

const PATH_LINE_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  maxWidth: 'var(--line-length)',
};

// A visible prefix names the value for screen readers, so the raw path is never
// announced in isolation (phishing-mimicry hygiene); no dynamic aria-label needed.
const CODE_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken)',
  borderRadius: 'var(--radius-sm)',
  color: 'var(--color-ink-muted)',
  display: 'inline',
  fontFamily: 'var(--font-mono)',
  fontSize: 'var(--text-sm)',
  overflowWrap: 'anywhere',
  padding: 'var(--space-1) var(--space-2)',
};

const ACTIONS_STYLE: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-3)',
};

const LINK_IN_BUTTON_STYLE: CSSProperties = {
  color: 'inherit',
  textDecoration: 'none',
};

const SUPPORT_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
};

/** Display form of the attempted path: decoded for readability, length-clamped. */
function safeDecodePath(pathname: string): string {
  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    // A malformed escape (%ZZ, %E0%A4%A) must not blank the error page itself.
    // The raw pathname is equally safe to render as JSX text.
    decoded = pathname;
  }
  return decoded.slice(0, MAX_DISPLAY_PATH_LENGTH);
}

/**
 * Catch-all fallback for unmatched URLs, rendered by the router at the `*`
 * route. Static and zero-network: names the attempted path, then offers two
 * way-back links plus a support line. Only `location.pathname` is echoed —
 * never `search` or `hash`, which may carry tokens.
 */
export default function NotFoundPage(): ReactElement {
  const location = useLocation();
  const headingRef = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    headingRef.current?.focus({ preventScroll: true });
  }, []);

  const attemptedPath = safeDecodePath(location.pathname);

  return (
    /* The router owns shell-vs-shellless mounting for this route; the component
       is authored to be the single <main> landmark of its rendered subtree. */
    <main style={MAIN_STYLE}>
      <section aria-labelledby="nf-title" style={SECTION_STYLE}>
        <h1 id="nf-title" ref={headingRef} tabIndex={-1} style={HEADING_STYLE}>
          Page not found
        </h1>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
          <p style={BODY_STYLE}>
            The page you&rsquo;re looking for isn&rsquo;t available. It may have been moved, or the
            link you followed is outdated.
          </p>
          <p style={PATH_LINE_STYLE}>
            You were trying to access:{' '}
            <code style={CODE_STYLE}>{attemptedPath}</code>
          </p>
        </div>
        <div className="nf-actions" style={ACTIONS_STYLE}>
          {/* Wrapper Button is taken out of the tab order (tabIndex -1); the real
              tab stop and accessible name live on the inner Link's visible text.
              iconOnlyLabel satisfies Button's dev-build text assertion, which
              cannot statically walk children inside a <Link> component. */}
          <Button iconOnlyLabel="Report history" size="md" tabIndex={-1} variant="secondary">
            <Link style={LINK_IN_BUTTON_STYLE} to="/history">
              Report history
            </Link>
          </Button>
          <Button iconOnlyLabel="Home" size="md" tabIndex={-1} variant="secondary">
            <Link style={LINK_IN_BUTTON_STYLE} to="/">
              Home
            </Link>
          </Button>
        </div>
        <p style={SUPPORT_STYLE}>If you believe this is an error, contact IT Support.</p>
      </section>
    </main>
  );
}
