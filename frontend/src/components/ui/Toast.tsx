/**
 * Toast atom + module-level pub/sub bus.
 *
 * `toastBus` is importable from plain TS (no React) so the API client and
 * stores can push notifications from outside the render tree. `Toast` is the
 * presentational list item rendered by `ToastHost`, which owns the
 * `role="status"` / `aria-live="polite"` wrapper — screen-reader announcement
 * happens solely through that live region's DOM mutation, never via
 * `a11y.announce()` (double-announcement guard).
 *
 * SECURITY CONTRACT: `title`, `description` and `action.label` are untrusted
 * display strings (they may originate from upstream error mappings). They are
 * rendered exclusively as JSX text children — no `dangerouslySetInnerHTML`, no
 * raw DOM insertion, no payload-derived SVG or class interpolation (CWE-79).
 * The bus holds payloads in memory only; nothing is persisted or logged.
 */

import { useEffect, useRef, useState } from 'react';
import type { ReactElement } from 'react';

export type ToastTone = 'info' | 'success' | 'warning' | 'error';

export interface ToastPayload {
  id?: string;
  tone: ToastTone;
  title: string;
  description?: string;
  action?: { label: string; onClick: () => void };
  durationMs?: number;
}

export interface ToastProps extends ToastPayload {
  onDismiss: () => void;
  /** Set by ToastHost while the 150ms exit animation plays after bus removal. */
  isExiting?: boolean;
}

/** Closed set for tone resolution — never trust the payload's raw `tone`. */
const TONES: readonly ToastTone[] = ['info', 'success', 'warning', 'error'];

export const DEFAULT_TOAST_DURATION_MS = 6000;
export const ERROR_TOAST_DURATION_MS = 10000;
export const MAX_CONCURRENT_TOASTS = 5;

/** Ephemeral DOM key / dismiss handle only — never a security identifier. */
function createToastId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `toast-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

/**
 * Resolves the effective auto-dismiss window: explicit finite positive
 * `durationMs` wins; otherwise error gets 10s, all other tones 6s.
 */
export function resolveToastDuration(tone: ToastTone, durationMs?: number): number {
  if (typeof durationMs === 'number' && Number.isFinite(durationMs) && durationMs > 0) {
    return durationMs;
  }
  return tone === 'error' ? ERROR_TOAST_DURATION_MS : DEFAULT_TOAST_DURATION_MS;
}

// Upstream error text can carry newlines/null bytes; keep the accessible name
// from corrupting screen-reader output (strip control chars, cap length).
function sanitizeForAriaLabel(value: string): string {
  return value.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, 120);
}

type ToastListener = (items: ToastPayload[]) => void;

let items: ToastPayload[] = [];
const listeners = new Set<ToastListener>();

function notify(): void {
  const snapshot = [...items];
  listeners.forEach((listener) => listener(snapshot));
}

/**
 * In-memory pub/sub bus for notification feedback from any call site, React
 * or not. Module-scoped singleton — never attached to `window`, never
 * serialized to storage.
 */
export const toastBus = {
  /**
   * Queues a toast and returns its id (usable later with `dismiss`). Throws on
   * an empty title, an unknown tone, or a non-finite `durationMs`. At
   * `MAX_CONCURRENT_TOASTS`, the oldest entry is evicted FIFO.
   */
  push(payload: ToastPayload): string {
    if (typeof payload.title !== 'string' || payload.title.trim() === '') {
      throw new Error('toastBus: ToastPayload.title is required');
    }
    if (!TONES.includes(payload.tone)) {
      throw new Error(`toastBus: tone must be one of ${TONES.join(', ')}`);
    }
    if (payload.durationMs !== undefined && !Number.isFinite(payload.durationMs)) {
      throw new Error('toastBus: durationMs must be a finite number');
    }

    const id = payload.id ?? createToastId();
    const next = [...items, { ...payload, id }];
    items =
      next.length > MAX_CONCURRENT_TOASTS
        ? next.slice(next.length - MAX_CONCURRENT_TOASTS)
        : next;
    notify();
    return id;
  },

  /**
   * Registers `listener`, invokes it immediately with the current snapshot,
   * and returns an idempotent unsubscribe for `useEffect` teardown.
   */
  subscribe(listener: ToastListener): () => void {
    listeners.add(listener);
    listener([...items]);
    return () => {
      listeners.delete(listener);
    };
  },

  /** Removes the toast with `id`; no-op when it is already gone. */
  dismiss(id: string): void {
    if (!items.some((item) => item.id === id)) {
      return;
    }
    items = items.filter((item) => item.id !== id);
    notify();
  },

  /** Clears the whole stack (backing control for ToastHost's dismiss-all). */
  dismissAll(): void {
    if (items.length === 0) {
      return;
    }
    items = [];
    notify();
  },
};

/** Static per-tone glyphs; distinct shapes keep tones readable without color. */
function ToneIcon({ tone }: { tone: ToastTone }): ReactElement | null {
  const shared = {
    className: 'ui-toast__icon-svg',
    width: 20,
    height: 20,
    viewBox: '0 0 20 20',
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: 1.75,
    strokeLinecap: 'round' as const,
    strokeLinejoin: 'round' as const,
    'aria-hidden': true,
    focusable: false,
  };
  switch (tone) {
    case 'success':
      return (
        <svg {...shared}>
          <circle cx="10" cy="10" r="7.5" />
          <path d="M6.5 10.5 9 13l4.5-5.5" />
        </svg>
      );
    case 'warning':
      return (
        <svg {...shared}>
          <path d="M10 3 18 16.5H2Z" />
          <path d="M10 8v4" />
          <path d="M10 14.5h.01" />
        </svg>
      );
    case 'error':
      return (
        <svg {...shared}>
          <circle cx="10" cy="10" r="7.5" />
          <path d="M7.5 7.5 12.5 12.5M12.5 7.5 7.5 12.5" />
        </svg>
      );
    case 'info':
      return (
        <svg {...shared}>
          <circle cx="10" cy="10" r="7.5" />
          <path d="M10 9v4.5" />
          <path d="M10 6h.01" />
        </svg>
      );
    default:
      return null;
  }
}

/**
 * Presentational toast: `<li>` inside ToastHost's polite live region. Title
 * and description are JSX text only; focus order is action, then dismiss; the
 * auto-dismiss timer pauses while focus is anywhere in the toast subtree
 * (WCAG 2.2.1) and never traps focus.
 */
export function Toast({
  tone,
  title,
  description,
  action,
  durationMs,
  onDismiss,
  isExiting = false,
}: ToastProps): ReactElement {
  const safeTone: ToastTone = TONES.includes(tone) ? tone : 'info';
  const duration = resolveToastDuration(safeTone, durationMs);

  const rootRef = useRef<HTMLLIElement>(null);
  const onDismissRef = useRef(onDismiss);
  onDismissRef.current = onDismiss;

  const remainingRef = useRef(duration);
  const [isPaused, setIsPaused] = useState(false);
  const firedActionRef = useRef(false);

  useEffect(() => {
    if (isPaused) {
      return undefined;
    }
    const startedAt = Date.now();
    const timer = window.setTimeout(() => {
      remainingRef.current = 0;
      onDismissRef.current();
    }, remainingRef.current);
    return () => {
      window.clearTimeout(timer);
      // Bank the unused budget so a pause/resume cycle never extends the toast.
      remainingRef.current = Math.max(
        0,
        remainingRef.current - (Date.now() - startedAt),
      );
    };
  }, [isPaused]);

  useEffect(() => {
    const el = rootRef.current;
    if (!el) {
      return undefined;
    }
    const pause = (): void => setIsPaused(true);
    const resume = (event: FocusEvent): void => {
      // Moving focus between elements inside this toast keeps it paused.
      if (event.relatedTarget instanceof Node && el.contains(event.relatedTarget)) {
        return;
      }
      setIsPaused(false);
    };
    el.addEventListener('focusin', pause);
    el.addEventListener('focusout', resume);
    return () => {
      el.removeEventListener('focusin', pause);
      el.removeEventListener('focusout', resume);
    };
  }, []);

  const handleAction = (): void => {
    if (!action || firedActionRef.current) {
      return;
    }
    firedActionRef.current = true;
    action.onClick();
  };

  const className = [
    'ui-toast',
    `ui-toast--${safeTone}`,
    isExiting ? 'ui-toast--exit' : 'ui-toast--enter',
  ].join(' ');

  return (
    <li ref={rootRef} className={className}>
      <span className="ui-toast__icon">
        <ToneIcon tone={safeTone} />
      </span>

      <div className="ui-toast__body">
        <p className="ui-toast__title">{title}</p>
        {description ? (
          <p className="ui-toast__description">{description}</p>
        ) : null}
        {action ? (
          <button
            type="button"
            className="ui-toast__action"
            onClick={handleAction}
          >
            {action.label}
          </button>
        ) : null}
      </div>

      <button
        type="button"
        className="ui-toast__dismiss"
        aria-label={`Dismiss notification: ${sanitizeForAriaLabel(title)}`}
        onClick={onDismiss}
      >
        <svg
          className="ui-toast__dismiss-icon"
          width="16"
          height="16"
          viewBox="0 0 16 16"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          aria-hidden="true"
          focusable="false"
        >
          <path d="M4 4 12 12M12 4 4 12" />
        </svg>
      </button>
    </li>
  );
}

export default Toast;
