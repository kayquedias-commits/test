/**
 * 403 landing page for route guards: explains which capability is missing and
 * offers safe exits. Presentation mirror only — ROLE_LABELS is UI copy and the
 * server re-validates every request independently.
 */

import { useEffect, useRef, useState } from 'react';
import type { CSSProperties, KeyboardEvent, ReactElement } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ROLE_LABELS } from '../auth/permissions';
import { Button } from '../components/ui/Button';

// Derived from the label map so this file adds no second role vocabulary; the
// keys are exactly the canonical Role union the guard resolves.
type Role = keyof typeof ROLE_LABELS;

export interface ForbiddenPageProps {
  /** Roles the attempted route demands, injected by the guard's route config. */
  requiredRoles?: Role[];
  /** The signed-in user's own roles, injected by the auth context mirror. */
  currentRoles?: Role[];
  /** Opaque server-generated reference; never read from the URL or referrer. */
  correlationId?: string;
}

const COPY_FEEDBACK_MS = 2000;

function roleLabel(role: Role): string {
  // A role added server-side ahead of this mirror degrades to its raw code
  // rather than rendering "undefined" in front of a finance user.
  return ROLE_LABELS[role] ?? String(role);
}

/** "A, B or C" join; falls back to a plain list when Intl is unavailable. */
function formatList(items: readonly string[]): string {
  try {
    return new Intl.ListFormat('en', { style: 'long', type: 'conjunction' }).format([...items]);
  } catch {
    if (items.length === 0) return '';
    if (items.length === 1) return items[0] ?? '';
    return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1] ?? ''}`;
  }
}

function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

const PAGE_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-surface-sunken)',
  boxSizing: 'border-box',
  display: 'flex',
  fontFamily: 'var(--font-sans)',
  justifyContent: 'center',
  minHeight: 'calc(100vh - var(--space-16))',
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
  maxWidth: 480,
  minHeight: 320,
  padding: 'clamp(var(--space-6), 4vw, var(--space-8))',
  width: '100%',
};

// Decorative: the heading, the "Error 403" caption and the copy carry the
// meaning, so the glyph is hidden from AT. Amber warning tone, never danger red
// — this is a permission boundary, not a data-loss event.
const GLYPH_STYLE: CSSProperties = {
  alignItems: 'center',
  background: '#FFFBEB', // one-off amber tint; no soft-warning token exists
  borderRadius: 'var(--radius-full)',
  color: 'var(--color-warning)',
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
  fontSize: 'var(--text-base)',
  fontWeight: 'var(--font-normal)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  maxWidth: '42ch',
  overflowWrap: 'break-word',
};

const EMPHASIS_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontWeight: 'var(--font-semibold)',
};

const CAPTION_STYLE: CSSProperties = {
  alignItems: 'center',
  color: 'var(--color-ink-muted)',
  display: 'flex',
  flexWrap: 'wrap',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-medium)',
  gap: 'var(--space-2)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
};

const REFERENCE_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken)',
  borderRadius: 'var(--radius-sm)',
  color: 'var(--color-ink)',
  fontFamily: 'var(--font-mono)',
  fontSize: 'var(--text-xs)',
  padding: 'var(--space-1) var(--space-2)',
};

const COPY_BUTTON_STYLE: CSSProperties = {
  background: 'transparent',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-sm)',
  color: 'var(--color-primary)',
  cursor: 'pointer',
  display: 'inline-flex',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-xs)',
  fontWeight: 'var(--font-medium)',
  minHeight: 'var(--touch-target)',
  minWidth: 'var(--touch-target)',
  padding: '0 var(--space-2)',
  transition: 'background-color var(--transition-fast)',
};

const ACTIONS_STYLE: CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-3)',
  marginTop: 'var(--space-3)',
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
  width: 'fit-content',
};

const SUBHEAD_STYLE: CSSProperties = {
  color: 'var(--color-ink)',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-semibold)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
};

// Block list, not flex: flex items can drop `list-style` decimal markers in
// some engines, and the numbering carries the "ordered steps" meaning.
const STEPS_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  listStyle: 'decimal',
  margin: 0,
  paddingLeft: 'var(--space-6)',
};

const STEP_ITEM_STYLE: CSSProperties = {
  marginBottom: 'var(--space-2)',
};

const SUMMARY_STYLE: CSSProperties = {
  color: 'var(--color-primary)',
  cursor: 'pointer',
  display: 'inline-flex',
  fontSize: 'var(--text-sm)',
  fontWeight: 'var(--font-medium)',
  minHeight: 'var(--touch-target)',
};

const VISUALLY_HIDDEN_STYLE: CSSProperties = {
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: '1px',
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: '1px',
};

const NEXT_STEPS: readonly string[] = [
  'Request the missing access from your administrator.',
  'Sign in with a different account if one of your accounts has the required role.',
  'Return to your dashboard to continue with your own reports.',
];

export function ForbiddenPage({
  requiredRoles,
  currentRoles,
  correlationId,
}: ForbiddenPageProps): ReactElement {
  const navigate = useNavigate();
  const headingRef = useRef<HTMLHeadingElement | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [reducedMotion] = useState<boolean>(prefersReducedMotion);
  const [entered, setEntered] = useState<boolean>(reducedMotion);
  const [referenceCopied, setReferenceCopied] = useState<boolean>(false);

  // Mount-only: re-focusing on a requiredRoles change would steal focus from a
  // user who has already tabbed to the actions.
  useEffect(() => {
    headingRef.current?.focus();
  }, []);

  useEffect(() => {
    if (reducedMotion) return;
    const frame = requestAnimationFrame(() => setEntered(true));
    return () => cancelAnimationFrame(frame);
  }, [reducedMotion]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
    };
  }, []);

  // Normalize once so empty/absent/malformed prop arrays all take the same
  // (generic-copy) path without per-use optional chaining.
  const required = Array.isArray(requiredRoles) ? requiredRoles : [];
  const current = Array.isArray(currentRoles) ? currentRoles : [];
  const requiredLabel = formatList(required.map(roleLabel));
  const currentLabel = formatList(current.map(roleLabel));
  const roleWord = required.length === 1 ? 'role' : 'roles';

  const handleKeyDown = (event: KeyboardEvent<HTMLElement>): void => {
    // Passive escape hatch for repeat 403s; nothing else on this page uses Esc.
    if (event.key === 'Escape') {
      event.preventDefault();
      navigate('/');
    }
  };

  const handleCopyReference = (): void => {
    if (!correlationId) return;
    try {
      void navigator.clipboard
        .writeText(correlationId)
        .then(() => {
          setReferenceCopied(true);
          if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
          copyTimerRef.current = setTimeout(() => setReferenceCopied(false), COPY_FEEDBACK_MS);
        })
        .catch(() => {
          // Blocked clipboard (permissions or insecure context): the reference
          // stays selectable, so no dead-end message is shown.
          setReferenceCopied(false);
        });
    } catch {
      setReferenceCopied(false);
    }
  };

  const cardStyle: CSSProperties = reducedMotion
    ? CARD_STYLE
    : {
        ...CARD_STYLE,
        opacity: entered ? 1 : 0,
        transform: entered ? 'translateY(0)' : 'translateY(8px)',
        transition: 'opacity var(--transition-slow), transform var(--transition-slow)',
      };

  return (
    <main onKeyDown={handleKeyDown} style={PAGE_STYLE}>
      <section aria-busy={false} aria-labelledby="forbidden-title" role="status" style={cardStyle}>
        <span aria-hidden="true" style={GLYPH_STYLE}>
          <svg aria-hidden="true" focusable="false" height={24} viewBox="0 0 24 24" width={24}>
            <path
              d="M7 10V8a5 5 0 0 1 10 0v2"
              fill="none"
              stroke="currentColor"
              strokeLinecap="round"
              strokeWidth="2"
            />
            <rect
              fill="none"
              height="9"
              rx="2"
              stroke="currentColor"
              strokeWidth="2"
              width="12"
              x="6"
              y="10"
            />
            <circle cx="12" cy="14.5" fill="currentColor" r="1.4" />
          </svg>
        </span>

        <h1 id="forbidden-title" ref={headingRef} style={TITLE_STYLE} tabIndex={-1}>
          You don't have access to this area
        </h1>

        <p style={BODY_STYLE}>
          {required.length > 0 ? (
            <>
              This area is restricted to people with the{' '}
              <strong style={EMPHASIS_STYLE}>{requiredLabel}</strong> {roleWord}.{' '}
              {current.length > 0 ? (
                <>
                  Your current roles: <strong style={EMPHASIS_STYLE}>{currentLabel}</strong>.
                </>
              ) : (
                'If you need this capability, ask your administrator to review your access.'
              )}
            </>
          ) : (
            <>
              This page requires permissions your account doesn't currently include. If you
              believe this is incorrect, please contact your administrator.
            </>
          )}
        </p>

        <p style={CAPTION_STYLE}>
          Error 403
          {correlationId ? (
            <>
              {/* Visually-hidden prefix instead of aria-label: a bare span has
                  the generic role, where aria-label is prohibited. */}
              <span style={REFERENCE_STYLE}>
                <span style={VISUALLY_HIDDEN_STYLE}>Reference </span>
                {correlationId}
              </span>
              <button
                aria-label="Copy correlation reference"
                onClick={handleCopyReference}
                style={COPY_BUTTON_STYLE}
                type="button"
              >
                Copy
              </button>
              <span role="status">{referenceCopied ? 'Copied' : ''}</span>
            </>
          ) : null}
        </p>

        <div style={ACTIONS_STYLE}>
          <Button block variant="secondary" onClick={() => navigate('/')}>
            Back to my dashboard
          </Button>
          <Link style={PLAIN_LINK_STYLE} to="/login">
            Sign in with a different account
          </Link>
        </div>

        <div style={{ marginTop: 'var(--space-3)' }}>
          <h2 style={SUBHEAD_STYLE}>What to do next</h2>
          <ol style={STEPS_STYLE}>
            {NEXT_STEPS.map((step) => (
              <li key={step} style={STEP_ITEM_STYLE}>
                {step}
              </li>
            ))}
          </ol>
        </div>

        <details style={{ marginTop: 'var(--space-1)' }}>
          <summary style={SUMMARY_STYLE}>Why am I seeing this?</summary>
          <p style={{ ...BODY_STYLE, fontSize: 'var(--text-sm)', marginTop: 'var(--space-2)' }}>
            Access to report areas is limited by role so that preparing, approving and auditing
            financial reports stay properly separated. Your account doesn't currently include the
            role this area requires — nothing is wrong with the report or the system.
          </p>
        </details>
      </section>
    </main>
  );
}

export default ForbiddenPage;
