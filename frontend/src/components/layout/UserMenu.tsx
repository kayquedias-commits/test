import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  CSSProperties,
  FocusEvent as ReactFocusEvent,
  KeyboardEvent as ReactKeyboardEvent,
  PointerEvent as ReactPointerEvent,
  ReactElement,
} from 'react';
import { useLocation, useNavigate } from 'react-router-dom';

import { useAuth } from '@/auth/AuthProvider';
import { Button } from '@/components/ui/Button';
import '../../styles/tokens.css';

/**
 * Signed-in identity menu in the AppShell header cluster: who you are, which
 * roles/jurisdiction govern what you're seeing, whether the session is
 * MFA-stepped-up, and a sign-out that is always reachable (Nielsen #1, #3).
 *
 * Disclosure menu per WAI-ARIA APG: the trigger owns `aria-haspopup`/
 * `aria-expanded`; the popover is `role="menu"` whose only actionable item is
 * Sign out. Identity and MFA rows live in a `role="group"` (an allowed owned
 * role of `menu`) rather than as `menuitem`s, so screen readers read them as
 * content and axe's menu child-role rule stays clean.
 *
 * @security Renders display-safe principal claims as JSX text nodes only — never
 * the JWT itself, `jti`/`exp`, or `data_restrictions` detail. Role tokens resolve
 * through a compile-time whitelist so an unexpected `roles[]` entry becomes a
 * static label instead of raw claim text (CWE-79). Email/`sub` never reaches an
 * `href`/`src`. Sign-out is a `<button>` calling `logout()` (which owns token
 * clearing and the server-side POST), then a `replace` navigation carrying no
 * query string, so no identifier leaks via history or referrer headers.
 */

// Whitelist resolution, not interpolation: a tampered or IdP-injected claim
// string must never reach the DOM verbatim.
const ROLE_LABELS: Record<string, string> = {
  viewer: 'Viewer',
  generator: 'Generator',
  approver: 'Approver',
  admin: 'Admin',
};
const UNKNOWN_ROLE_LABEL = 'Unknown role';

// Long claim values must not blow out a 320px popover or bloat the DOM.
const MAX_CLAIM_CHARS = 64;

// A clicked control takes focus on its own; stealing it back would break tab
// order for the element the user actually aimed at.
const FOCUSABLE_SELECTOR =
  'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),summary,[tabindex]:not([tabindex="-1"])';

const TRIGGER_BASE: CSSProperties = {
  alignItems: 'center',
  background: 'transparent',
  border: '1px solid transparent',
  borderRadius: 'var(--radius-md)',
  boxSizing: 'border-box',
  color: 'var(--color-ink)',
  cursor: 'pointer',
  display: 'inline-flex',
  fontFamily: 'var(--font-sans)',
  gap: 'var(--space-2)',
  minHeight: 'var(--touch-target)',
  minWidth: 'var(--touch-target)',
  padding: 'var(--space-2) var(--space-3)',
  textAlign: 'start',
  transition: 'background-color var(--transition-fast), box-shadow var(--transition-fast)',
};

const AVATAR_BASE: CSSProperties = {
  alignItems: 'center',
  background: 'var(--color-primary)',
  borderRadius: 'var(--radius-full)',
  color: 'var(--color-primary-contrast)',
  display: 'inline-flex',
  flexShrink: 0,
  fontSize: 'var(--text-xs)',
  fontWeight: 'var(--font-semibold)',
  height: 'var(--space-8)',
  justifyContent: 'center',
  letterSpacing: '0.02em',
  lineHeight: 1,
  width: 'var(--space-8)',
};

const CHIP_BASE: CSSProperties = {
  alignSelf: 'flex-start',
  borderRadius: 'var(--radius-full)',
  fontSize: 'var(--text-xs)',
  fontWeight: 'var(--font-medium)',
  lineHeight: 'var(--leading-normal)',
  padding: '2px var(--space-2)',
};

function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ');
}

function safeMatches(query: string): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia(query).matches;
  } catch {
    return false;
  }
}

/** Up to two initials from a display name; falls back to leading alphanumerics. */
function initialsOf(source: string): string {
  const words = source.split(/\s+/).filter((word) => /[A-Za-z0-9]/.test(word));
  const letters = words
    .slice(0, 2)
    .map((word) => (word.match(/[A-Za-z0-9]/) ?? [''])[0].toUpperCase())
    .join('');
  return letters || source.replace(/[^A-Za-z0-9]/g, '').slice(0, 2).toUpperCase() || '?';
}

/** Caps a claim value; also collapses non-strings so `undefined` never renders. */
function bounded(value: unknown): string {
  if (typeof value !== 'string') return '';
  return value.length > MAX_CLAIM_CHARS ? `${value.slice(0, MAX_CLAIM_CHARS)}…` : value;
}

export interface UserMenuProps {
  className?: string;
}

/**
 * Signed-in identity disclosure menu (identity, roles, jurisdiction, MFA state,
 * sign-out). Renders nothing while anonymous and a disabled skeleton trigger
 * while the session is still resolving.
 */
export function UserMenu({ className }: UserMenuProps): ReactElement | null {
  const { principal, isLoading, mfaAcr, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [open, setOpen] = useState(false);
  const [entered, setEntered] = useState(false);
  const [hovered, setHovered] = useState(false);
  const [focusVisible, setFocusVisible] = useState(false);
  const [reducedMotion, setReducedMotion] = useState<boolean>(() =>
    safeMatches('(prefers-reduced-motion: reduce)'),
  );

  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return undefined;
    let list: MediaQueryList;
    try {
      list = window.matchMedia('(prefers-reduced-motion: reduce)');
    } catch {
      return undefined;
    }
    const onChange = (event: MediaQueryListEvent): void => setReducedMotion(event.matches);
    setReducedMotion(list.matches);
    if (typeof list.addEventListener === 'function') {
      list.addEventListener('change', onChange);
      return () => list.removeEventListener('change', onChange);
    }
    // Safari < 14 only exposes the deprecated listener pair.
    list.addListener(onChange);
    return () => list.removeListener(onChange);
  }, []);

  // Corrupt-but-present auth state degrades to what is safe to show, never "undefined".
  const displayName = bounded(principal?.name) || 'Signed in';
  const accountLabel = bounded(principal?.email) || bounded(principal?.sub);
  const avatarInitials = initialsOf(bounded(principal?.name) || bounded(principal?.sub));

  const roleLabels = useMemo(() => {
    const raw = Array.isArray(principal?.roles) ? principal?.roles : [];
    const labels: string[] = [];
    for (const role of raw) {
      const resolved = (typeof role === 'string' ? ROLE_LABELS[role] : undefined) ?? UNKNOWN_ROLE_LABEL;
      if (!labels.includes(resolved)) labels.push(resolved);
    }
    return labels;
  }, [principal?.roles]);

  const jurisdiction = bounded(principal?.jurisdiction);

  // The enter animation touches only opacity/transform (zero CLS); reduced
  // motion skips it entirely while keeping the same DOM and ARIA state.
  useEffect(() => {
    if (!open) {
      setEntered(false);
      return undefined;
    }
    if (typeof window.requestAnimationFrame !== 'function') {
      setEntered(true);
      return undefined;
    }
    const frame = window.requestAnimationFrame(() => setEntered(true));
    return () => window.cancelAnimationFrame(frame);
  }, [open]);

  const focusMenuItem = useCallback((): void => {
    // The ghost Button does not forward a ref, so the menuitem is addressed by role.
    wrapperRef.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus();
  }, []);

  // Opening must move focus into the menu (APG); the lone menuitem is the target.
  useEffect(() => {
    if (open) focusMenuItem();
  }, [focusMenuItem, open]);

  useEffect(() => {
    if (!open) return undefined;

    const onPointerDown = (event: PointerEvent): void => {
      const target = event.target;
      if (target instanceof Node && wrapperRef.current?.contains(target)) return;
      setOpen(false);
      const takesFocus =
        target instanceof HTMLElement && target.closest(FOCUSABLE_SELECTOR) !== null;
      if (!takesFocus) triggerRef.current?.focus();
    };

    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') {
        event.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
        return;
      }
      // Tab exits the menu (APG) — close without intercepting the keypress.
      if (event.key === 'Tab') {
        setOpen(false);
        return;
      }
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp' || event.key === 'Home' || event.key === 'End') {
        event.preventDefault();
        // One menuitem: roving focus wraps onto itself rather than escaping the menu.
        focusMenuItem();
      }
    };

    // Capture phase so an outside press closes before the target handles it.
    document.addEventListener('pointerdown', onPointerDown, true);
    document.addEventListener('keydown', onKeyDown, true);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown, true);
      document.removeEventListener('keydown', onKeyDown, true);
    };
  }, [focusMenuItem, open]);

  // Route change closes the menu; focus follows the new route, not the trigger.
  useEffect(() => {
    setOpen(false);
  }, [location.pathname]);

  const handleSignOut = useCallback((): void => {
    setOpen(false);
    // logout() clears the in-memory token store synchronously; the router call
    // must not carry the prior route or any identifier in the URL.
    logout();
    navigate('/login', { replace: true });
  }, [logout, navigate]);

  const handleTriggerKeyDown = useCallback(
    (event: ReactKeyboardEvent<HTMLButtonElement>): void => {
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        setOpen(true);
        focusMenuItem();
      }
    },
    [focusMenuItem],
  );

  const handleTriggerFocus = useCallback((event: ReactFocusEvent<HTMLButtonElement>): void => {
    try {
      setFocusVisible(event.currentTarget.matches(':focus-visible'));
    } catch {
      // jsdom lacks :focus-visible — assume visible focus rather than lose the ring.
      setFocusVisible(true);
    }
  }, []);

  const wrapperClass = cx('layout-user-menu', className);

  if (principal === null) {
    if (!isLoading) return null;
    return (
      <div className={wrapperClass} style={{ display: 'inline-flex', position: 'relative' }}>
        <button
          aria-disabled="true"
          aria-label="Loading user profile"
          className="layout-user-menu__trigger layout-user-menu__trigger--loading"
          disabled
          style={{ ...TRIGGER_BASE, cursor: 'default' }}
          type="button"
        >
          <span
            aria-hidden="true"
            className="layout-user-menu__avatar layout-user-menu__avatar--skeleton"
            style={{ ...AVATAR_BASE, background: 'var(--color-skeleton)' }}
          />
          <span
            aria-hidden="true"
            className="layout-user-menu__name-skeleton"
            style={{
              background: 'var(--color-skeleton)',
              borderRadius: 'var(--radius-sm)',
              height: 'var(--space-3)',
              width: 'var(--space-12)',
            }}
          />
        </button>
      </div>
    );
  }

  const mfaVerified = mfaAcr !== null && mfaAcr !== undefined;
  const mfaText = mfaVerified
    ? 'MFA verified for this session'
    : 'Standard session — step-up required for privileged actions';

  const triggerStyle: CSSProperties = {
    ...TRIGGER_BASE,
    background: open
      ? 'var(--color-surface-sunken)'
      : hovered
        ? 'var(--color-surface-hover)'
        : 'transparent',
    boxShadow: focusVisible ? 'var(--focus-ring)' : 'none',
    transition: reducedMotion ? 'none' : TRIGGER_BASE.transition,
  };

  const popoverStyle: CSSProperties = {
    background: 'var(--color-surface-raised)',
    borderRadius: 'var(--radius-lg)',
    boxShadow: 'var(--shadow-lg)',
    boxSizing: 'border-box',
    display: 'flex',
    flexDirection: 'column',
    gap: 'var(--space-1)',
    maxWidth: 'min(320px, calc(100vw - var(--space-8)))',
    minWidth: '260px',
    opacity: entered ? 1 : 0,
    padding: 'var(--space-3)',
    position: 'absolute',
    right: 0,
    top: 'calc(100% + var(--space-2))',
    transform: entered ? 'translateY(0) scale(1)' : 'translateY(-4px) scale(0.98)',
    transformOrigin: 'top right',
    transition: reducedMotion ? 'none' : 'opacity var(--transition-fast), transform var(--transition-fast)',
    zIndex: 'var(--z-dropdown)',
  };

  return (
    <div
      className={wrapperClass}
      ref={wrapperRef}
      style={{ display: 'inline-flex', position: 'relative' }}
    >
      <button
        aria-expanded={open}
        aria-haspopup="menu"
        className="layout-user-menu__trigger"
        ref={triggerRef}
        style={triggerStyle}
        type="button"
        onBlur={() => setFocusVisible(false)}
        onClick={() => setOpen((current) => !current)}
        onFocus={handleTriggerFocus}
        onPointerEnter={(event: ReactPointerEvent<HTMLButtonElement>) => {
          // Mirrors Button's `@media (hover: hover)` guard: no stuck hover on touch.
          if (event.pointerType !== 'touch') setHovered(true);
        }}
        onPointerLeave={() => setHovered(false)}
        onKeyDown={handleTriggerKeyDown}
      >
        <span aria-hidden="true" className="layout-user-menu__avatar" style={AVATAR_BASE}>
          {avatarInitials}
        </span>
        <span
          className="layout-user-menu__name"
          style={{
            fontWeight: 'var(--font-semibold)',
            lineHeight: 'var(--leading-tight)',
            maxWidth: '140px',
            overflow: 'hidden',
            textOverflow: 'ellipsis',
            whiteSpace: 'nowrap',
          }}
        >
          {displayName}
        </span>
        <ChevronIcon reducedMotion={reducedMotion} rotated={open} />
      </button>

      {open && (
        <div
          aria-orientation="vertical"
          className="layout-user-menu__popover"
          role="menu"
          style={popoverStyle}
        >
          <div
            aria-label="Signed-in account"
            className="layout-user-menu__identity"
            role="group"
            style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1)' }}
          >
            <span
              className="layout-user-menu__display-name"
              style={{
                color: 'var(--color-ink)',
                fontSize: 'var(--text-base)',
                fontWeight: 'var(--font-semibold)',
                lineHeight: 'var(--leading-tight)',
                overflowWrap: 'break-word',
              }}
            >
              {displayName}
            </span>
            {accountLabel !== '' && (
              <span
                className="layout-user-menu__email"
                style={{
                  color: 'var(--color-ink-muted)',
                  fontSize: 'var(--text-sm)',
                  lineHeight: 'var(--leading-normal)',
                  overflowWrap: 'anywhere',
                }}
              >
                {accountLabel}
              </span>
            )}
            {(roleLabels.length > 0 || jurisdiction !== '') && (
              <span
                className="layout-user-menu__roles"
                style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-1)', marginTop: 'var(--space-1)' }}
              >
                {roleLabels.map((label) => (
                  <span
                    className="layout-user-menu__chip layout-user-menu__chip--role"
                    key={label}
                    style={{
                      ...CHIP_BASE,
                      background: 'var(--color-surface-sunken)',
                      color: 'var(--color-primary)',
                    }}
                  >
                    {label}
                  </span>
                ))}
                {jurisdiction !== '' && (
                  <span
                    className="layout-user-menu__chip layout-user-menu__chip--jurisdiction"
                    style={{
                      ...CHIP_BASE,
                      background: 'var(--color-surface-sunken)',
                      color: 'var(--color-ink-muted)',
                    }}
                  >
                    {jurisdiction}
                  </span>
                )}
              </span>
            )}
            <span
              className={`layout-user-menu__mfa layout-user-menu__mfa--${mfaVerified ? 'verified' : 'standard'}`}
              style={{
                alignItems: 'center',
                color: 'var(--color-ink-muted)',
                display: 'flex',
                fontSize: 'var(--text-sm)',
                gap: 'var(--space-2)',
                lineHeight: 'var(--leading-normal)',
                marginTop: 'var(--space-2)',
                overflowWrap: 'break-word',
              }}
            >
              <LockIcon />
              {mfaText}
            </span>
          </div>

          <hr
            aria-hidden="true"
            className="layout-user-menu__separator"
            role="none"
            style={{
              border: 'none',
              borderTop: '1px solid var(--color-border)',
              margin: 'var(--space-2) 0',
            }}
          />

          <div className="layout-user-menu__item" role="none">
            <Button
              block
              className="layout-user-menu__sign-out"
              role="menuitem"
              size="sm"
              style={{ color: 'var(--color-ink)', justifyContent: 'flex-start' }}
              tabIndex={0}
              variant="ghost"
              onClick={handleSignOut}
            >
              Sign out
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}

export default UserMenu;

/** Trigger disclosure affordance; state lives in `aria-expanded`, so it is decorative. */
function ChevronIcon({ reducedMotion, rotated }: { reducedMotion: boolean; rotated: boolean }): ReactElement {
  return (
    <svg
      aria-hidden="true"
      className="layout-user-menu__chevron"
      focusable="false"
      height={16}
      style={{
        flexShrink: 0,
        transform: rotated ? 'rotate(180deg)' : 'none',
        transition: reducedMotion ? 'none' : 'transform var(--transition-fast)',
      }}
      viewBox="0 0 16 16"
      width={16}
    >
      <path d="M3.5 6 8 10.5 12.5 6" fill="none" stroke="currentColor" strokeLinecap="round" strokeWidth="1.5" />
    </svg>
  );
}

/** Session-assurance affordance; the adjacent sentence carries the information. */
function LockIcon(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      className="layout-user-menu__mfa-icon"
      focusable="false"
      height={16}
      style={{ flexShrink: 0 }}
      viewBox="0 0 16 16"
      width={16}
    >
      <rect height="6" rx="1.2" width="9" x="3.5" y="7" fill="none" stroke="currentColor" strokeWidth="1.4" />
      <path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" fill="none" stroke="currentColor" strokeWidth="1.4" />
    </svg>
  );
}
