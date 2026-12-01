import { isValidElement, useEffect, useState } from 'react';
import type { CSSProperties, ReactElement, ReactNode } from 'react';
import { Button } from './Button';
import '../../styles/tokens.css';

/** Guided next step rendered through the canonical Button atom. */
export interface EmptyStateAction {
  label: string;
  onClick: () => void;
}

/**
 * Props for the reusable empty-state panel.
 *
 * Caller integration invariants — this molecule cannot enforce them itself:
 *  1. Mount only AFTER the fetch resolves with zero results. While
 *     `isLoading`, the parent shows a skeleton; this component is never a
 *     loading state, and it must never stand in for an error state.
 *  2. The parent rendering region owns the live announcement (`aria-live`,
 *     `aria-busy`) and must reserve a matching `min-height`; the fixed icon
 *     slot here keeps its own contribution to CLS at zero, but the
 *     list→empty swap is only shift-free if the wrapper does the same.
 *  3. A ReactElement `action` is rendered verbatim: the caller owns its
 *     ≥44x44 hit area, `:focus-visible` ring, and accessible name.
 *  4. `icon` accepts compile-time JSX/SVG only — never an SVG string parsed
 *     from an API response (embedded scripts would execute).
 *  5. Title/description must be specific and solution-oriented ("No reports
 *     match your filters"), never a bare "No data". With no fitting action,
 *     omit `action` entirely; a dead disabled CTA is worse than none.
 *  6. Put at most ONE primary action here; secondary hints belong in
 *     `children` so Hick's Law keeps the panel at a single decision.
 */
export interface EmptyStateProps {
  title: string;
  description?: ReactNode;
  action?: EmptyStateAction | ReactElement;
  icon?: ReactNode;
  className?: string;
  children?: ReactNode;
}

const ICON_SIZE_DESKTOP = 96;
const ICON_SIZE_NARROW = 72;

function safeMatches(query: string): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia(query).matches;
  } catch {
    return false;
  }
}

function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ');
}

function DefaultEmptyIcon(): ReactElement {
  // Neutral "blank document" motif: thin stroke, currentColor, no error or
  // warning semantics. A static literal — no external <use> or image refs.
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      height={ICON_SIZE_DESKTOP}
      style={{ height: '100%', width: '100%' }}
      viewBox="0 0 96 96"
      width={ICON_SIZE_DESKTOP}
    >
      <rect
        fill="none"
        height="72"
        rx="6"
        stroke="currentColor"
        strokeWidth="3"
        width="56"
        x="20"
        y="12"
      />
      <path
        d="M56 12 L76 32 L56 32 Z"
        fill="none"
        stroke="currentColor"
        strokeLinejoin="round"
        strokeWidth="3"
      />
      <path
        d="M32 48h32M32 60h32M32 72h20"
        fill="none"
        stroke="currentColor"
        strokeDasharray="6 6"
        strokeLinecap="round"
        strokeWidth="3"
      />
    </svg>
  );
}

/**
 * Static empty-state panel for zero-result sets, empty queues, and
 * no-history views. Plain `<div>` wrapper (the parent owns the landmark),
 * fixed-dimension illustration slot, `<h3>` title, muted description capped
 * at `--line-length`, and a single guided CTA as the most salient element.
 * Content is rendered as escaped JSX text only; there is no async logic.
 */
export function EmptyState({
  title,
  description,
  action,
  icon,
  className,
  children,
}: EmptyStateProps): ReactElement {
  const reducedMotion = safeMatches('(prefers-reduced-motion: reduce)');
  // One-shot rather than a live subscription like Button's: an empty state is
  // transient content — it unmounts on the next data load, so a resize while
  // mounted is not a supported interaction here.
  const [isNarrow, setIsNarrow] = useState<boolean>(() => safeMatches('(max-width: 767px)'));
  const [entered, setEntered] = useState<boolean>(reducedMotion);

  useEffect(() => {
    setIsNarrow(safeMatches('(max-width: 767px)'));
    if (reducedMotion) return undefined;
    if (typeof requestAnimationFrame !== 'function') {
      setEntered(true);
      return undefined;
    }
    // Two frames: the panel must paint at opacity 0 once before the move to 1
    // registers as a transition instead of being coalesced away.
    let second = 0;
    const first = requestAnimationFrame(() => {
      second = requestAnimationFrame(() => setEntered(true));
    });
    return () => {
      cancelAnimationFrame(first);
      if (second) cancelAnimationFrame(second);
    };
  }, [reducedMotion]);

  const rootStyle: CSSProperties = {
    alignItems: 'center',
    display: 'flex',
    flexDirection: 'column',
    gap: isNarrow ? 'var(--space-2)' : 'var(--space-3)',
    minHeight: '200px',
    opacity: entered ? 1 : 0,
    padding: isNarrow ? 'var(--space-6)' : 'var(--space-8)',
    textAlign: 'center',
    transition: reducedMotion ? 'none' : 'opacity var(--transition-slow)',
  };

  const iconBoxStyle: CSSProperties = {
    alignItems: 'center',
    color: 'var(--color-ink-muted)',
    display: 'flex',
    flexShrink: 0,
    height: isNarrow ? ICON_SIZE_NARROW : ICON_SIZE_DESKTOP,
    justifyContent: 'center',
    opacity: 0.55,
    overflow: 'hidden',
    width: isNarrow ? ICON_SIZE_NARROW : ICON_SIZE_DESKTOP,
  };

  const titleStyle: CSSProperties = {
    color: 'var(--color-ink)',
    fontFamily: 'var(--font-sans)',
    fontSize: 'var(--text-xl)',
    fontWeight: 'var(--font-semibold)',
    lineHeight: 'var(--leading-tight)',
    margin: 0,
  };

  const descriptionStyle: CSSProperties = {
    color: 'var(--color-ink-muted)',
    fontFamily: 'var(--font-sans)',
    fontSize: 'var(--text-sm)',
    fontWeight: 'var(--font-normal)',
    lineHeight: 'var(--leading-normal)',
    margin: 0,
    maxWidth: isNarrow ? '100%' : 'var(--line-length)',
  };

  const actionStyle: CSSProperties = {
    marginTop: 'var(--space-1)',
  };

  const childrenStyle: CSSProperties = {
    color: 'var(--color-ink-muted)',
    fontFamily: 'var(--font-sans)',
    fontSize: 'var(--text-sm)',
    lineHeight: 'var(--leading-normal)',
    maxWidth: isNarrow ? '100%' : 'var(--line-length)',
    marginTop: 'var(--space-4)',
  };

  let renderedAction: ReactNode = null;
  if (isValidElement(action)) {
    renderedAction = action;
  } else if (action) {
    renderedAction = (
      <Button
        onClick={action.onClick}
        style={isNarrow ? { maxWidth: '280px', width: '100%' } : undefined}
        variant="primary"
      >
        {action.label}
      </Button>
    );
  }

  return (
    <div className={cx('ui-empty-state', className)} style={rootStyle}>
      <div className="ui-empty-state__icon" style={iconBoxStyle}>
        {icon ?? <DefaultEmptyIcon />}
      </div>
      <h3 className="ui-empty-state__title" style={titleStyle}>
        {title}
      </h3>
      {description != null && (
        <p className="ui-empty-state__description" style={descriptionStyle}>
          {description}
        </p>
      )}
      {renderedAction !== null && (
        <div className="ui-empty-state__action" style={actionStyle}>
          {renderedAction}
        </div>
      )}
      {children != null && (
        <div className="ui-empty-state__children" style={childrenStyle}>
          {children}
        </div>
      )}
    </div>
  );
}
