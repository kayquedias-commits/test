/**
 * Declarative route/render guard for role-gated personas (Tech Spec §6.3).
 *
 * Single source of truth for persona gating: the router wraps guarded routes
 * (`<RequireRole roles={[...]}><Route/></RequireRole>`) and in-page affordances
 * use `useHasPermission`, so both read the same claims and the same
 * role→permission matrix. Terminal states, in evaluation order: boot loading →
 * page-shaped skeleton; unauthenticated → /login with a preserved return path;
 * authenticated without a required role → in-place 403 (ForbiddenPage owns all
 * denial copy); `mfa` route without step-up acr → inline step-up prompt (the
 * user holds the role — a silent 403 there would hide the one action that
 * unlocks the screen); otherwise children render unchanged. The guard fetches
 * nothing: every branch is a synchronous claim evaluation (INP-safe).
 * Jurisdiction/data-restriction claims pass through untouched to children;
 * data scoping is enforced server-side by RLS, never here.
 *
 * @security NOT AN AUTHORIZATION CONTROL (OWASP A01: Broken Access Control).
 * RequireRole and useHasPermission shape visibility only. Every API call the
 * rendered children make carries a Bearer token whose scopes are re-validated
 * server-side (Tech Spec §5.2, Module D); deleting or bypassing this guard
 * grants access to no endpoint, and adding one grants none. `useHasPermission`
 * never gates execution. All strings (role labels via ForbiddenPage, step-up
 * error copy) render exclusively through JSX text nodes — no
 * dangerouslySetInnerHTML, innerHTML, or claim-derived attribute values exist
 * in this tree (CWE-79), and no raw claim key or value is ever serialized into
 * a DOM attribute. Principal claims arrive already validated by
 * AuthProvider/oidc.ts; this file adds no claim parsing of its own.
 */

import { memo, useEffect, useRef, useState } from 'react';
import type { CSSProperties, KeyboardEvent, ReactElement, ReactNode } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';

import { useAuth } from './AuthProvider';
import { ApiError, useMfaStepUp } from './useMfaStepUp';
import { can } from './permissions';
import type { Action, Resource } from './permissions';
import { SkeletonBlock } from '../components/ui/SkeletonScreen';
import { ForbiddenPage } from '../pages/ForbiddenPage';
import type { Role } from '../types/auth';

const SKELETON_WRAPPER_STYLE: CSSProperties = {
  boxSizing: 'border-box',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-4)',
  minHeight: 400,
  width: '100%',
};

/**
 * Page-shaped loading state shown while the session boots. The wrapper fills
 * the parent grid/flex track and reserves a 400px floor so the skeleton→content
 * swap is a plain DOM replacement (CLS guard); it borrows the neutral shimmer
 * and `.visually-hidden` utilities from SkeletonBlock's co-located stylesheet.
 * No accent color and no readable text beyond the sr-only label — the skeleton
 * is a placeholder, not content.
 */
function RouteSkeleton(): ReactElement {
  return (
    <div aria-busy="true" role="status" style={SKELETON_WRAPPER_STYLE}>
      <span className="visually-hidden">Loading this page</span>
      <SkeletonBlock height={32} width="45%" />
      <SkeletonBlock height={16} width="100%" />
      <SkeletonBlock height={16} width="92%" />
      <SkeletonBlock height={16} width="70%" />
    </div>
  );
}

// Non-secret, static: echoed in IdP-owned UI and validated server-side at
// <= 256 chars. Never interpolate route paths or claim data into the reason.
const STEP_UP_REASON = 'Open a restricted area of your account';

const PANEL_STYLE: CSSProperties = {
  background: 'var(--color-surface)',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-lg)',
  boxShadow: 'var(--shadow-md)',
  boxSizing: 'border-box',
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--space-3)',
  marginInline: 'auto',
  maxWidth: 560,
  padding: 'clamp(var(--space-4), 4vw, var(--space-6)) clamp(var(--space-4), 4vw, var(--space-8))',
  width: '100%',
};

const HEADING_STYLE: CSSProperties = {
  alignItems: 'center',
  color: 'var(--color-ink)',
  display: 'flex',
  fontSize: 'var(--text-lg)',
  fontWeight: 'var(--font-semibold)',
  gap: 'var(--space-2)',
  lineHeight: 'var(--leading-tight)',
  margin: 0,
};

// Amber "action needed" tone, never danger red: the session is valid and this
// panel is a bridge, not a failure. Decorative — the heading carries the meaning.
const ICON_STYLE: CSSProperties = {
  color: 'var(--color-warning)',
  display: 'inline-flex',
  height: 24,
  width: 24,
};

const BODY_STYLE: CSSProperties = {
  color: 'var(--color-ink-muted)',
  fontSize: 'var(--text-base)',
  fontWeight: 'var(--font-normal)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
  maxWidth: '65ch',
};

const ERROR_STYLE: CSSProperties = {
  color: 'var(--color-danger, #B91C1C)',
  fontSize: 'var(--text-sm)',
  lineHeight: 'var(--leading-normal)',
  margin: 0,
};

const ACTIONS_STYLE: CSSProperties = {
  alignItems: 'center',
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--space-4)',
  marginTop: 'var(--space-1)',
};

const PRIMARY_BUTTON_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-primary)',
  border: 'none',
  borderRadius: 'var(--radius-md)',
  color: '#FFFFFF',
  cursor: 'pointer',
  display: 'inline-flex',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-base)',
  fontWeight: 'var(--font-semibold)',
  gap: 'var(--space-2)',
  justifyContent: 'center',
  minHeight: 'var(--touch-target, 44px)',
  minWidth: 200,
  padding: 'var(--space-2) var(--space-4)',
  transition: 'background-color var(--transition-fast)',
};

const GHOST_BUTTON_STYLE: CSSProperties = {
  alignItems: 'center',
  background: 'transparent',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-md)',
  color: 'var(--color-ink)',
  cursor: 'pointer',
  display: 'inline-flex',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--text-base)',
  fontWeight: 'var(--font-medium)',
  justifyContent: 'center',
  minHeight: 'var(--touch-target, 44px)',
  padding: 'var(--space-2) var(--space-4)',
  transition: 'background-color var(--transition-fast)',
};

// Co-located like SkeletonScreen's sheet; animates transform only.
const SPINNER_CSS = `
@keyframes require-role-spin { to { transform: rotate(360deg); } }
.require-role-spinner {
  animation: require-role-spin 800ms linear infinite;
  border: 2px solid currentColor;
  border-top-color: transparent;
  border-radius: 50%;
  display: inline-block;
  flex-shrink: 0;
  height: 16px;
  width: 16px;
}
@media (prefers-reduced-motion: reduce) {
  .require-role-spinner { animation: none; }
}
`;

function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

/**
 * Inline step-up gate for `mfa` routes whose session lacks the step-up acr.
 * The role check already passed, so this reads as "one action to continue":
 * heading, reason, Verify, Go back — nothing else. Copy stays generic by
 * design: which factors are configured and the IdP endpoint are the IdP's to
 * reveal in its own UI, not the app's to enumerate here. Challenge mechanics
 * (redirect round-trip, cross-reload promise bridge) belong entirely to
 * useMfaStepUp; this panel only triggers it and reflects `isChallenging`/`error`.
 */
function StepUpPanel(): ReactElement {
  const navigate = useNavigate();
  const { requireStepUp, isChallenging, error } = useMfaStepUp();
  const ctaRef = useRef<HTMLButtonElement | null>(null);
  const reducedMotion = prefersReducedMotion();
  const [entered, setEntered] = useState<boolean>(reducedMotion);

  // The panel replaces the requested content, so focus moves to its primary
  // action on mount; rAF lets the entry frame paint first.
  useEffect(() => {
    const frame = requestAnimationFrame(() => ctaRef.current?.focus());
    return () => cancelAnimationFrame(frame);
  }, []);

  useEffect(() => {
    if (reducedMotion) return undefined;
    const frame = requestAnimationFrame(() => setEntered(true));
    return () => cancelAnimationFrame(frame);
  }, [reducedMotion]);

  const panelStyle: CSSProperties = reducedMotion
    ? PANEL_STYLE
    : {
        ...PANEL_STYLE,
        opacity: entered ? 1 : 0,
        transform: entered ? 'translateY(0)' : 'translateY(4px)',
        transition: 'opacity var(--transition-fast), transform var(--transition-fast)',
      };

  const handleVerify = (): void => {
    // User-initiated only — never auto-fired from an effect (would race the
    // 401 re-auth flow into a redirect loop). Success updates `mfaAcr` in the
    // session store and the guard re-renders children; rejection surfaces via
    // the hook's `error` state, so the token itself is never retained here.
    void requireStepUp(STEP_UP_REASON).catch(() => undefined);
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLElement>): void => {
    if (event.key === 'Escape') {
      event.preventDefault();
      navigate(-1);
    }
  };

  // Both step-up error classes carry only static, pre-approved copy; the hook
  // retains no raw detail, so nothing further needs sanitizing.
  const errorText =
    error === null
      ? null
      : error instanceof ApiError
        ? error.userMessage
        : error.message;

  return (
    <aside
      aria-busy={isChallenging}
      aria-labelledby="step-up-title"
      onKeyDown={handleKeyDown}
      // Announce only the transient in-progress state; the initial panel is
      // announced by the heading focus move instead of an assertive alert.
      role={isChallenging ? 'status' : undefined}
      style={panelStyle}
    >
      <style>{SPINNER_CSS}</style>
      <h2 id="step-up-title" style={HEADING_STYLE}>
        <span aria-hidden="true" style={ICON_STYLE}>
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
        Additional verification required
      </h2>
      <p style={BODY_STYLE}>
        Your session is valid, but this area needs one more security check before it opens. Verify
        to continue.
      </p>
      {errorText !== null ? (
        <p role="alert" style={ERROR_STYLE}>
          {errorText}
        </p>
      ) : null}
      <div style={ACTIONS_STYLE}>
        <button
          aria-busy={isChallenging}
          aria-disabled={isChallenging}
          disabled={isChallenging}
          onClick={handleVerify}
          ref={ctaRef}
          style={{
            ...PRIMARY_BUTTON_STYLE,
            ...(isChallenging ? { cursor: 'not-allowed', opacity: 0.6 } : null),
          }}
          type="button"
        >
          {isChallenging ? <span aria-hidden="true" className="require-role-spinner" /> : null}
          {isChallenging ? 'Verifying…' : 'Verify with MFA'}
        </button>
        <button onClick={() => navigate(-1)} style={GHOST_BUTTON_STYLE} type="button">
          Go back
        </button>
      </div>
    </aside>
  );
}

export interface RequireRoleProps {
  /** Roles allowed to see this screen; any one of them suffices. */
  roles: Role[];
  /** Additionally require the session's step-up `acr` (privileged screens). */
  mfa?: boolean;
  children: ReactNode;
}

/**
 * Route-level persona gate. Returns children unchanged (zero wrapper DOM, so
 * parent CSS Grid/Flex track assignment is untouched) when the session passes;
 * otherwise renders exactly one terminal state. Role check precedes the MFA
 * check: a user without the role is denied outright, not invited to verify.
 */
export const RequireRole = memo(function RequireRole({
  roles,
  mfa = false,
  children,
}: RequireRoleProps): ReactElement {
  const { principal, isAuthenticated, isLoading, requiresMfaStepUp } = useAuth();
  const location = useLocation();

  if (isLoading) {
    return <RouteSkeleton />;
  }

  if (!isAuthenticated) {
    // Path component only: query strings and hashes can smuggle token-bearing
    // or sensitive params through the login round-trip (CWE-601 surface); the
    // target route's own loader re-applies its params, and AuthProvider/oidc.ts
    // apply the same-origin sanitizer to whatever return path survives.
    // `state` is memory-only History state — a hard refresh yields null and
    // LoginPage degrades to its default landing route, never a crash.
    //
    // SameSite=Strict is what makes this branch correct for anonymous
    // deep-link visits from external pages: the session cookie is withheld on
    // cross-site top-level navigation, so the guard sees an anonymous session
    // and routes to /login. That redirect IS the CSRF defense — never weaken
    // the cookie policy to "preserve deep links".
    return <Navigate replace state={{ returnTo: location.pathname }} to="/login" />;
  }

  const required = Array.isArray(roles) ? roles : [];
  const owned = principal?.roles ?? [];
  if (!required.some((role) => owned.includes(role))) {
    // requiredRoles is the route's compile-time literal; the user's own roles
    // are deliberately withheld so the denial never enumerates which accounts
    // hold which roles. Omitting currentRoles also routes the "no roles at
    // all" misconfiguration to ForbiddenPage's admin-contact copy.
    return <ForbiddenPage requiredRoles={[...required]} />;
  }

  if (mfa && requiresMfaStepUp) {
    return <StepUpPanel />;
  }

  // Fragment emits zero DOM nodes: identity-preserving for layout grids and
  // aria-live containment, per the guard's transparency contract.
  return <>{children}</>;
});

/**
 * Boolean affordance gate (nav items, CTAs — e.g. a Viewer's absent Generate
 * button). Computed synchronously on every render from the current principal so
 * a token refresh is reflected immediately; a useState/useEffect derivation
 * would create a one-render flash-of-permitted-content. Fail-closed and safe
 * to call while the session is still loading (`can([])` returns false).
 * Visibility only — the server re-checks every call this affordance leads to.
 */
export function useHasPermission(action: Action, resource: Resource): boolean {
  const { principal } = useAuth();
  return can(principal?.roles ?? [], action, resource);
}

export default RequireRole;
