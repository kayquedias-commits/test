import { Fragment, useEffect, isValidElement, useState } from 'react';
import type {
  ButtonHTMLAttributes,
  CSSProperties,
  FocusEvent,
  KeyboardEvent,
  PointerEvent,
  ReactElement,
  ReactNode,
} from 'react';
import '../../styles/tokens.css';

type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger';
type ButtonSize = 'sm' | 'md' | 'lg';

/**
 * Props for the canonical action Button.
 *
 * Parent integration invariants — the atom cannot enforce these itself:
 *  1. At most ONE `variant="primary"` per screen region (Von Restorff). Enforce
 *     with a lint rule, not runtime logic.
 *  2. Set `loading={true}` synchronously BEFORE `await`ing the request, so the
 *     <100ms feedback contract holds even on a slow handler branch.
 *  3. Render a secondary "Cancel" Button as a sibling whenever a generation CTA
 *     is `loading` (Nielsen #3: user control and freedom).
 *  4. A disabled CTA is not self-explanatory: point `aria-describedby` at a hint
 *     that states WHY (e.g. "Select a range of 5 years or less").
 *  5. Disabling removes the button from the tab order: when you disable it mid
 *     interaction, move focus to the Cancel sibling or a `role="status"` region.
 *  6. `iconOnlyLabel` is mandatory; the dev throw below does not ship in
 *     production builds, so keep a lint/axe assertion in CI.
 *
 * Security: do not pass `formaction` or `form` through the attribute spread —
 * code review should reject them on `type="submit"` buttons (form-target
 * redirection). CSRF tokens remain the owning form's responsibility.
 */
export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  /** `primary` carries the single accent fill — one per screen region only. */
  variant?: ButtonVariant;
  /** `md`/`sm` are 44px min-height; `lg` is 48px. The touch floor never drops. */
  size?: ButtonSize;
  /** Shows the spinner, sets aria-busy/disabled, and locks the width. */
  loading?: boolean;
  /** Full-width block layout for mobile thumb-zone footers. */
  block?: boolean;
  /** Required when children are icon-only; becomes the accessible name. */
  iconOnlyLabel?: string;
}

const SIZE_STYLES: Record<ButtonSize, CSSProperties> = {
  // Square min-width == min-height keeps icon-only usage at the 44x44 floor.
  sm: {
    minHeight: 'var(--touch-target)',
    minWidth: 'var(--touch-target)',
    padding: 'var(--space-2) var(--space-3)',
    fontSize: 'var(--text-sm)',
  },
  md: {
    minHeight: 'var(--touch-target)',
    minWidth: 'var(--touch-target)',
    padding: 'var(--space-3) var(--space-6)',
    fontSize: 'var(--text-base)',
  },
  lg: {
    minHeight: 'var(--space-12)',
    minWidth: 'var(--space-12)',
    padding: 'var(--space-4) var(--space-8)',
    fontSize: 'var(--text-lg)',
  },
};

const SPINNER_SIZE: Record<ButtonSize, number> = { sm: 16, md: 16, lg: 18 };

// Every variant carries a 1px border so switching variant never shifts layout.
// Secondary/danger borders use --color-ink-muted: tokens.css defines no
// border-strong token, and --color-border (#D1D5DB) sits under the 3:1
// non-text contrast floor for a control's own boundary (SC 1.4.11).
const VARIANT_STYLES: Record<ButtonVariant, CSSProperties> = {
  primary: {
    background: 'var(--color-primary)',
    // Only white token in the token set; also the contrast pair for danger fill.
    color: 'var(--color-primary-contrast)',
    border: '1px solid transparent',
    boxShadow: 'var(--shadow-sm)',
  },
  secondary: {
    background: 'var(--color-surface-raised)',
    color: 'var(--color-ink)',
    border: '1px solid var(--color-ink-muted)',
  },
  ghost: {
    background: 'transparent',
    color: 'var(--color-ink)',
    border: '1px solid transparent',
    boxShadow: 'none',
  },
  danger: {
    background: 'var(--color-danger)',
    color: 'var(--color-primary-contrast)',
    border: '1px solid transparent',
    boxShadow: 'var(--shadow-sm)',
  },
};

const HOVER_STYLES: Record<ButtonVariant, CSSProperties> = {
  primary: { background: 'var(--color-primary-hover)', boxShadow: 'var(--shadow-md)' },
  secondary: { background: 'var(--color-surface-hover)', border: '1px solid var(--color-ink)', boxShadow: 'var(--shadow-md)' },
  ghost: { background: 'var(--color-surface-hover)', border: '1px solid var(--color-border)', boxShadow: 'none' },
  // No danger hover rung in tokens.css; elevation carries the state instead of a
  // second red that would drop contrast or read as "disabled".
  danger: { background: 'var(--color-danger)', boxShadow: 'var(--shadow-md)' },
};

// No danger/ghost "active" rung exists; the scale(0.98) press is the feedback.
const PRESSED_STYLES: Record<ButtonVariant, CSSProperties> = {
  primary: { background: 'var(--color-primary-active)', boxShadow: 'none' },
  secondary: { background: 'var(--color-surface-sunken)', boxShadow: 'none' },
  ghost: { background: 'var(--color-surface-sunken)', boxShadow: 'none' },
  danger: { background: 'var(--color-danger)', boxShadow: 'none' },
};

const DISABLED_STYLE: CSSProperties = {
  background: 'var(--color-surface-sunken)',
  color: 'var(--color-ink-muted)',
  border: '1px solid var(--color-ink-muted)',
  boxShadow: 'none',
  cursor: 'not-allowed',
};

// Windows High Contrast / forced-colors: hand the palette back to the system.
const FORCED_COLORS_STYLE: CSSProperties = {
  background: 'ButtonFace',
  border: '1px solid ButtonText',
  color: 'ButtonText',
  boxShadow: 'none',
};

const VISUALLY_HIDDEN: CSSProperties = {
  clip: 'rect(0 0 0 0)',
  clipPath: 'inset(50%)',
  height: '1px',
  overflow: 'hidden',
  position: 'absolute',
  whiteSpace: 'nowrap',
  width: '1px',
};

const PRESS_MS = 80; // below the 100ms perceptual-delay threshold (Doherty)

function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ');
}

/** Fail-safe env probe: an unknown environment never throws in production. */
function isDevOrTestBuild(): boolean {
  const env = (globalThis as { process?: { env?: { NODE_ENV?: string } } }).process?.env;
  return env?.NODE_ENV === 'development' || env?.NODE_ENV === 'test';
}

/** True when children yield visible text; host elements/Fragments are walked. */
function hasTextContent(node: ReactNode): boolean {
  if (node === null || node === undefined || typeof node === 'boolean') return false;
  if (typeof node === 'number' || typeof node === 'bigint') return true;
  if (typeof node === 'string') return node.trim().length > 0;
  if (Array.isArray(node)) return node.some(hasTextContent);
  if (isValidElement(node) && (node.type === Fragment || typeof node.type === 'string')) {
    return hasTextContent((node.props as { children?: ReactNode }).children);
  }
  return false;
}

function safeMatches(query: string): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia(query).matches;
  } catch {
    return false;
  }
}

function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState<boolean>(() => safeMatches(query));

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    let list: MediaQueryList;
    try {
      list = window.matchMedia(query);
    } catch {
      return;
    }
    const onChange = (event: MediaQueryListEvent) => setMatches(event.matches);
    setMatches(list.matches);
    if (typeof list.addEventListener === 'function') {
      list.addEventListener('change', onChange);
      return () => list.removeEventListener('change', onChange);
    }
    // Safari < 14 only exposes the deprecated listener pair.
    list.addListener(onChange);
    return () => list.removeListener(onChange);
  }, [query]);

  return matches;
}

/** jsdom lacks :focus-visible; assume visible focus rather than losing the ring. */
function isFocusVisible(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  try {
    return target.matches(':focus-visible');
  } catch {
    return true;
  }
}

/**
 * Canonical primary-action button for every persona surface (Generate, Approve,
 * Export, Confirm). Native `<button type="button">`, 44x44 touch floor on all
 * sizes, and an explicit default/hover/active/focus-visible/disabled/loading
 * matrix. Hover and press are wired through pointer events because inline
 * styles cannot express pseudo-classes and a CSP of `style-src 'self'` drops
 * injected `<style>` blocks; `pointerType !== 'touch'` reproduces the
 * `@media (hover: hover)` guard that prevents stuck hover on tablets.
 */
export function Button({
  variant = 'secondary',
  size = 'md',
  loading = false,
  block = false,
  iconOnlyLabel,
  type = 'button',
  disabled = false,
  className,
  style,
  children,
  onPointerDown,
  onPointerUp,
  onPointerEnter,
  onPointerLeave,
  onPointerCancel,
  onKeyDown,
  onKeyUp,
  onFocus,
  onBlur,
  ...rest
}: ButtonProps): ReactElement {
  if (isDevOrTestBuild() && !hasTextContent(children) && !iconOnlyLabel) {
    throw new Error(
      'Button: provide visible text children, or pass iconOnlyLabel when children are icon-only (WCAG 4.1.2).',
    );
  }

  const reducedMotion = useMediaQuery('(prefers-reduced-motion: reduce)');
  const forcedColors = useMediaQuery('(forced-colors: active)');
  const [hovered, setHovered] = useState(false);
  const [pressed, setPressed] = useState(false);
  const [focusVisible, setFocusVisible] = useState(false);

  const isDisabled = disabled || loading;

  // Stuck press/hover visuals survive a loading flip otherwise (focus leaves the
  // element while it is disabled, so no up/leave event ever arrives).
  useEffect(() => {
    if (isDisabled) {
      setPressed(false);
      setHovered(false);
      setFocusVisible(false);
    }
  }, [isDisabled]);

  const stateStyle: CSSProperties = {};
  if (isDisabled) {
    // Loading keeps the variant fill (looks "working"); plain disabled goes sunken
    // and flat, so the two states stay visually distinguishable.
    Object.assign(stateStyle, loading ? { ...VARIANT_STYLES[variant], cursor: 'wait' } : DISABLED_STYLE);
  } else if (pressed) {
    Object.assign(stateStyle, PRESSED_STYLES[variant], { transform: 'scale(0.98)' });
  } else if (hovered) {
    Object.assign(stateStyle, HOVER_STYLES[variant]);
  }
  if (focusVisible && !isDisabled) {
    stateStyle.boxShadow = 'var(--focus-ring)';
  }
  if (forcedColors) {
    Object.assign(stateStyle, FORCED_COLORS_STYLE);
  }

  const transition = reducedMotion
    ? 'none'
    : `background-color var(--transition-fast), border-color var(--transition-fast), box-shadow var(--transition-fast), opacity var(--transition-fast), transform ${PRESS_MS}ms ease-out`;

  const baseStyle: CSSProperties = {
    alignItems: 'center',
    boxSizing: 'border-box',
    display: block ? 'flex' : 'inline-flex',
    fontFamily: 'var(--font-sans)',
    fontWeight: 'var(--font-semibold)',
    gap: 'var(--space-2)',
    justifyContent: 'center',
    letterSpacing: '0.01em',
    lineHeight: 'var(--leading-tight)',
    textDecoration: 'none',
    textTransform: 'none',
    touchAction: 'manipulation',
    transition,
    WebkitTapHighlightColor: 'transparent',
    width: block ? '100%' : undefined,
  };

  const mergedStyle: CSSProperties = {
    ...baseStyle,
    ...SIZE_STYLES[size],
    ...VARIANT_STYLES[variant],
    ...stateStyle,
    // Consumer style wins last, without !important.
    ...style,
  };

  const spinnerPx = SPINNER_SIZE[size];

  const handlePointerDown = (event: PointerEvent<HTMLButtonElement>): void => {
    if (!isDisabled) setPressed(true);
    onPointerDown?.(event);
  };

  const handlePointerUp = (event: PointerEvent<HTMLButtonElement>): void => {
    setPressed(false);
    onPointerUp?.(event);
  };

  const handlePointerEnter = (event: PointerEvent<HTMLButtonElement>): void => {
    if (!isDisabled && event.pointerType !== 'touch') setHovered(true);
    onPointerEnter?.(event);
  };

  const handlePointerLeave = (event: PointerEvent<HTMLButtonElement>): void => {
    setPressed(false);
    setHovered(false);
    onPointerLeave?.(event);
  };

  const handlePointerCancel = (event: PointerEvent<HTMLButtonElement>): void => {
    setPressed(false);
    setHovered(false);
    onPointerCancel?.(event);
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLButtonElement>): void => {
    if (!isDisabled && (event.key === ' ' || event.key === 'Enter')) setPressed(true);
    onKeyDown?.(event);
  };

  const handleKeyUp = (event: KeyboardEvent<HTMLButtonElement>): void => {
    setPressed(false);
    onKeyUp?.(event);
  };

  const handleFocus = (event: FocusEvent<HTMLButtonElement>): void => {
    setFocusVisible(isFocusVisible(event.currentTarget));
    onFocus?.(event);
  };

  const handleBlur = (event: FocusEvent<HTMLButtonElement>): void => {
    setPressed(false);
    setHovered(false);
    setFocusVisible(false);
    onBlur?.(event);
  };

  return (
    <button
      aria-busy={loading ? true : undefined}
      aria-disabled={isDisabled ? true : undefined}
      aria-label={iconOnlyLabel}
      className={cx(
        'ui-button',
        `ui-button--${variant}`,
        `ui-button--${size}`,
        loading && 'ui-button--loading',
        block && 'ui-button--block',
        className,
      )}
      disabled={isDisabled}
      style={mergedStyle}
      type={type}
      onBlur={handleBlur}
      onFocus={handleFocus}
      onKeyUp={handleKeyUp}
      onKeyDown={handleKeyDown}
      onPointerCancel={handlePointerCancel}
      onPointerDown={handlePointerDown}
      onPointerEnter={handlePointerEnter}
      onPointerLeave={handlePointerLeave}
      onPointerUp={handlePointerUp}
      {...rest}
    >
      {/* Spinner slot stays mounted and toggles opacity: mounting it conditionally
          would change flex content width and cost layout shift on every submit. */}
      <span
        aria-hidden={loading ? undefined : true}
        className="ui-button__spinner"
        role={loading ? 'status' : undefined}
        style={{
          display: 'inline-flex',
          flexShrink: 0,
          height: spinnerPx,
          opacity: loading ? 1 : 0,
          transition: reducedMotion ? 'none' : 'opacity var(--transition-fast)',
          width: spinnerPx,
        }}
      >
        <svg
          aria-hidden="true"
          focusable="false"
          height={spinnerPx}
          viewBox="0 0 24 24"
          width={spinnerPx}
        >
          <circle cx="12" cy="12" fill="none" r="10" stroke="currentColor" strokeOpacity="0.25" strokeWidth="3" />
          <circle
            cx="12"
            cy="12"
            fill="none"
            r="10"
            stroke="currentColor"
            strokeDasharray="16 63"
            strokeLinecap="round"
            strokeWidth="3"
          >
            {/* SMIL rather than @keyframes: keyframes cannot be declared inline and
                injected <style> breaks `style-src 'self'`. Omitting the animation for
                reduced motion keeps a static arc (feedback without movement). */}
            {!reducedMotion && (
              <animateTransform
                attributeName="transform"
                dur="0.8s"
                from="0 12 12"
                repeatCount="indefinite"
                to="360 12 12"
                type="rotate"
              />
            )}
          </circle>
        </svg>
        {loading && <span style={VISUALLY_HIDDEN}>Loading</span>}
      </span>
      <span
        className="ui-button__label"
        style={{
          alignItems: 'center',
          display: 'inline-flex',
          gap: 'var(--space-2)',
          // Label is kept in the DOM during loading so the accessible name and the
          // button width both survive the state change.
          opacity: loading ? 0.6 : 1,
          transition: reducedMotion ? 'none' : 'opacity var(--transition-fast)',
        }}
      >
        {children}
      </span>
    </button>
  );
}
