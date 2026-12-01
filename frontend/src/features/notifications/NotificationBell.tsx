/**
 * Header notification bell: unread-count badge plus a poll-backed feed dropdown
 * (capability #21; one-directional notifications per §4.3 — no WebSocket exists).
 *
 * Presentational organism only. Polling cadence, backoff, 429 handling,
 * idempotency and optimistic mark-read with rollback all live in
 * `api/hooks/useNotifications` + `app/store/notificationsSlice`; this component
 * reads them and never issues a request of its own. Disclosure behaviour
 * (Escape closes + focus returns, Tab exits, arrow/Home/End roving focus,
 * capture-phase outside press) mirrors the header UserMenu so the two menus in
 * the cluster behave identically (Jakob's Law, Nielsen #4).
 *
 * The badge is the ambient visibility-of-status channel: it is absent at zero
 * (removed from hit-testing via scale/opacity, never `visibility: hidden`, so
 * CLS stays 0), caps at `99+`, and is announced through the shared polite live
 * region only when the count *increases* — mark-read decrements must not speak.
 *
 * @security `message` is untrusted server text (see `types/api.ts`) and is
 * rendered exclusively as escaped JSX text nodes — no `dangerouslySetInnerHTML`,
 * no `innerHTML`. `report_id` is matched against an opaque-id pattern before it
 * is interpolated into an `href`; a non-matching value degrades to a
 * non-navigable row rather than an attacker-influenced URL (CWE-79 /
 * javascript:-URL). Event copy and icons resolve through a frozen compile-time
 * lookup with a static fallback — never dynamic `import()` of a component name
 * (CWE-94). The unread count is coerced to a finite integer before it reaches an
 * `aria-label` (type-confusion guard). No `eval`, `new Function`, or string
 * `setTimeout`/`setInterval` here; the only timer is a re-render clock while the
 * dropdown is open. Rollback copy stays generic — a server error body is never
 * surfaced (CWE-209).
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  CSSProperties,
  FocusEvent as ReactFocusEvent,
  KeyboardEvent as ReactKeyboardEvent,
  PointerEvent as ReactPointerEvent,
  ReactElement,
  ReactNode,
} from 'react';

import { useNotifications } from '@/api/hooks/useNotifications';
import { useNotificationsStore } from '@/app/store';
import { Badge } from '@/components/ui/Badge';
import { EmptyState } from '@/components/ui/EmptyState';
import type { NotificationItem } from '@/types/api';
import { FOCUSABLE_SELECTOR, announce, returnFocus } from '@/utils/a11y';
import { formatRelativeUTC } from '@/utils/dates';
import '../../styles/tokens.css';

/** Feed rows visible before the panel scrolls; keeps the open menu glanceable (Miller). */
const MAX_VISIBLE_ITEMS = 7;

/** Panel height ceiling. No `--dropdown-*` token exists, so this is the one literal. */
const PANEL_MAX_HEIGHT = '420px';

/** Untrusted server copy is capped so a pathological payload cannot blow out a 360px panel. */
const MAX_MESSAGE_CHARS = 160;

/** Badge cap: three glyphs max inside an 18px pill. */
const BADGE_CAP = 99;

/** Opaque identifier shape (`types/api.ts`); nothing else may reach an `href`. */
const OPAQUE_ID_PATTERN = /^(?:[A-Za-z0-9_-]{8,64}|\d{1,20})$/;

/** Full history lives on its own page; the bell is a peek, not the archive. */
const NOTIFICATION_CENTER_HREF = '/notifications';

/** Relative timestamps go stale silently — refresh them while the panel is open. */
const RELATIVE_TICK_MS = 60000;

const PANEL_ID = 'notification-bell-feed';

interface EventPresentation {
  /** Humanized action phrase in accounting-domain language (Nielsen #2). */
  label: string;
  icon: ReactNode;
  /** Icon-only tint; the text label always carries the meaning (SC 1.4.1). */
  color: string;
}

/** Stroke-only 16px shell, same grammar as `ui-badge` icons. */
function EventIcon({ children }: { children: ReactNode }): ReactElement {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      height={16}
      viewBox="0 0 24 24"
      width={16}
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      {children}
    </svg>
  );
}

/**
 * `event_type` -> { copy, icon shape, tint }. Distinct icon *shapes* per event
 * so meaning survives greyscale and colour-blind viewing. Keys are a closed
 * compile-time set; an unknown server event resolves to FALLBACK.
 */
const EVENT_PRESENTATION: Readonly<Record<string, EventPresentation>> = Object.freeze({
  approval_received: {
    label: 'Report approved',
    color: 'var(--color-success)',
    icon: (
      <EventIcon>
        <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
        <polyline points="22 4 12 14.01 9 11.01" />
      </EventIcon>
    ),
  },
  approval_requested: {
    label: 'Awaiting your review',
    color: 'var(--color-info)',
    icon: (
      <EventIcon>
        <polyline points="22 12 16 12 14 15 10 15 8 12 2 12" />
        <path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z" />
      </EventIcon>
    ),
  },
  job_completed: {
    label: 'Report generation complete',
    color: 'var(--color-warning)',
    icon: (
      <EventIcon>
        <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2" />
      </EventIcon>
    ),
  },
  generation_failed: {
    label: 'Report generation failed',
    color: 'var(--color-danger)',
    icon: (
      <EventIcon>
        <circle cx="12" cy="12" r="10" />
        <line x1="15" y1="9" x2="9" y2="15" />
        <line x1="9" y1="9" x2="15" y2="15" />
      </EventIcon>
    ),
  },
  report_submitted: {
    label: 'Report submitted',
    color: 'var(--color-ink-muted)',
    icon: (
      <EventIcon>
        <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
        <polyline points="14 2 14 8 20 8" />
      </EventIcon>
    ),
  },
  schedule_missed: {
    label: 'Scheduled report did not run',
    color: 'var(--color-warning)',
    icon: (
      <EventIcon>
        <path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
        <line x1="12" y1="9" x2="12" y2="13" />
        <line x1="12" y1="17" x2="12.01" y2="17" />
      </EventIcon>
    ),
  },
});

const FALLBACK_EVENT_PRESENTATION: EventPresentation = Object.freeze({
  label: 'Notification',
  color: 'var(--color-ink-muted)',
  icon: (
    <EventIcon>
      <path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" />
      <path d="M13.73 21a2 2 0 0 1-3.46 0" />
    </EventIcon>
  ),
});

const TRIGGER_BASE: CSSProperties = {
  alignItems: 'center',
  background: 'transparent',
  border: '1px solid transparent',
  borderRadius: 'var(--radius-full)',
  boxSizing: 'border-box',
  color: 'var(--color-ink)',
  cursor: 'pointer',
  display: 'inline-flex',
  fontFamily: 'var(--font-sans)',
  justifyContent: 'center',
  minHeight: 'var(--touch-target)',
  minWidth: 'var(--touch-target)',
  padding: 'var(--space-2)',
  transition: 'background-color var(--transition-fast), box-shadow var(--transition-fast)',
};

const BADGE_BASE: CSSProperties = {
  background: 'var(--color-danger)',
  borderRadius: 'var(--radius-full)',
  color: 'var(--color-primary-contrast)',
  fontFamily: 'var(--font-sans)',
  fontVariantNumeric: 'tabular-nums',
  fontSize: 'var(--text-xs)',
  fontWeight: 'var(--font-bold)',
  height: '18px',
  left: 'auto',
  lineHeight: '18px',
  minWidth: '18px',
  padding: '0 var(--space-1)',
  pointerEvents: 'none',
  position: 'absolute',
  right: '-4px',
  textAlign: 'center',
  top: '-4px',
};

const ITEM_BASE: CSSProperties = {
  alignItems: 'center',
  borderBottom: '1px solid var(--color-border)',
  borderLeft: '3px solid transparent',
  boxSizing: 'border-box',
  color: 'var(--color-ink)',
  display: 'flex',
  fontFamily: 'var(--font-sans)',
  gap: 'var(--space-3)',
  minHeight: '60px',
  padding: 'var(--space-3) var(--space-4)',
  textDecoration: 'none',
  transition: 'background-color var(--transition-fast), border-color var(--transition-fast)',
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

/** Collapses non-strings and caps length so untrusted copy stays bounded. */
function bounded(value: unknown, max: number): string {
  if (typeof value !== 'string') return '';
  return value.length > max ? `${value.slice(0, max)}…` : value;
}

/**
 * Builds the in-app target for a feed item. Returns null for anything that is
 * not a validated opaque id, so no server-supplied string reaches an `href`.
 */
function buildTargetHref(reportId: NotificationItem['report_id']): string | null {
  if (typeof reportId !== 'string') return null;
  const trimmed = reportId.trim();
  if (!OPAQUE_ID_PATTERN.test(trimmed)) return null;
  return `/reports/${encodeURIComponent(trimmed)}`;
}

function BellIcon({
  reducedMotion,
  ringing,
}: {
  reducedMotion: boolean;
  ringing: boolean;
}): ReactElement {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      height={20}
      style={{
        flexShrink: 0,
        transform: ringing ? 'rotate(-8deg)' : 'none',
        transition: reducedMotion ? 'none' : 'transform var(--transition-fast)',
      }}
      viewBox="0 0 24 24"
      width={20}
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" />
      <path d="M13.73 21a2 2 0 0 1-3.46 0" />
    </svg>
  );
}

/** Empty-feed motif: the same bell outline, sized for the EmptyState icon slot. */
function BellOffIcon(): ReactElement {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      height={96}
      style={{ height: '100%', width: '100%' }}
      viewBox="0 0 24 24"
      width={96}
      fill="none"
      stroke="currentColor"
      strokeWidth="1.2"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" />
      <path d="M13.73 21a2 2 0 0 1-3.46 0" />
    </svg>
  );
}

export interface NotificationBellProps {
  className?: string;
}

/**
 * Bell trigger + feed disclosure. The trigger's accessible name always carries
 * the live unread count, so the badge never needs to be read separately; feed
 * rows are real anchors so middle/Cmd-click opens the target report in a new
 * tab while a plain click marks read and navigates in-app.
 */
export function NotificationBell({ className }: NotificationBellProps): ReactElement {
  const { notifications, unreadCount, isLoading, isPolling, isPollingDegraded, markRead, markAllRead } =
    useNotifications();
  // Written only on a successful poll, so it is a true freshness anchor.
  const lastPolledAt = useNotificationsStore((state) => state.lastPolledAt);

  const [open, setOpen] = useState(false);
  const [entered, setEntered] = useState(false);
  const [hovered, setHovered] = useState(false);
  const [focusVisible, setFocusVisible] = useState(false);
  const [reducedMotion, setReducedMotion] = useState<boolean>(() =>
    safeMatches('(prefers-reduced-motion: reduce)'),
  );
  const [now, setNow] = useState<number>(() => Date.now());

  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const panelRef = useRef<HTMLDivElement | null>(null);
  const markAllRef = useRef<HTMLButtonElement | null>(null);
  const countBaselineRef = useRef<number | null>(null);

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

  const safeCount = Number.isFinite(unreadCount) && unreadCount > 0 ? Math.trunc(unreadCount) : 0;
  const visibleItems = useMemo(
    () => (Array.isArray(notifications) ? notifications.slice(0, MAX_VISIBLE_ITEMS) : []),
    [notifications],
  );
  const hasItems = visibleItems.length > 0;

  // Announce arrivals only, and never the session's first settled backlog —
  // arriving to a wall of spoken notifications is noise, not a status update.
  useEffect(() => {
    if (isLoading) return;
    const baseline = countBaselineRef.current;
    countBaselineRef.current = safeCount;
    if (baseline === null || safeCount <= baseline) return;
    const delta = safeCount - baseline;
    announce(`${delta} new notification${delta === 1 ? '' : 's'}`);
  }, [safeCount, isLoading]);

  // Relative labels ("5 min ago") must not silently age while the panel is open;
  // `utils/dates` deliberately owns no timers, so this component supplies the clock.
  useEffect(() => {
    if (!open) return undefined;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), RELATIVE_TICK_MS);
    return () => window.clearInterval(timer);
  }, [open]);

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

  const panelFocusables = useCallback((): HTMLElement[] => {
    const panel = panelRef.current;
    if (panel === null) return [];
    return Array.from(panel.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
      (el) => !el.hasAttribute('disabled') && el.getClientRects().length > 0,
    );
  }, []);

  const focusFirstPanelItem = useCallback((): void => {
    // Feed rows first (the reason the panel was opened); the header action is
    // the fallback; the container is the last resort so focus never hits <body>.
    const first = panelRef.current?.querySelector<HTMLElement>('a, button:not([disabled])');
    const target = first ?? markAllRef.current ?? panelRef.current;
    target?.focus();
  }, []);

  useEffect(() => {
    if (open) focusFirstPanelItem();
  }, [focusFirstPanelItem, open]);

  const closeAndRestoreFocus = useCallback((): void => {
    setOpen(false);
    returnFocus(triggerRef.current);
  }, []);

  useEffect(() => {
    if (!open) return undefined;

    const onPointerDown = (event: PointerEvent): void => {
      const target = event.target;
      if (target instanceof Node && wrapperRef.current?.contains(target)) return;
      setOpen(false);
      // A press that lands on a real control takes focus itself; stealing it
      // back would break tab order for the element the user actually aimed at.
      const takesFocus =
        target instanceof HTMLElement && target.closest(FOCUSABLE_SELECTOR) !== null;
      if (!takesFocus) returnFocus(triggerRef.current);
    };

    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') {
        event.preventDefault();
        closeAndRestoreFocus();
        return;
      }
      // Tab exits the panel (APG) — close without intercepting the keypress.
      if (event.key === 'Tab') {
        setOpen(false);
        return;
      }
      if (
        event.key !== 'ArrowDown' &&
        event.key !== 'ArrowUp' &&
        event.key !== 'Home' &&
        event.key !== 'End'
      ) {
        return;
      }
      event.preventDefault();
      const items = panelFocusables();
      if (items.length === 0) {
        focusFirstPanelItem();
        return;
      }
      const active = document.activeElement as HTMLElement | null;
      const index = active === null ? -1 : items.indexOf(active);
      let next: number;
      if (event.key === 'Home') next = 0;
      else if (event.key === 'End') next = items.length - 1;
      else if (index === -1) next = event.key === 'ArrowUp' ? items.length - 1 : 0;
      else next = (index + (event.key === 'ArrowUp' ? -1 : 1) + items.length) % items.length;
      items[next]?.focus();
    };

    // Capture phase so an outside press closes before the target handles it.
    document.addEventListener('pointerdown', onPointerDown, true);
    document.addEventListener('keydown', onKeyDown, true);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown, true);
      document.removeEventListener('keydown', onKeyDown, true);
    };
  }, [closeAndRestoreFocus, focusFirstPanelItem, open, panelFocusables]);

  const handleTriggerKeyDown = useCallback(
    (event: ReactKeyboardEvent<HTMLButtonElement>): void => {
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        setOpen(true);
        focusFirstPanelItem();
      }
    },
    [focusFirstPanelItem],
  );

  const handleTriggerFocus = useCallback((event: ReactFocusEvent<HTMLButtonElement>): void => {
    try {
      setFocusVisible(event.currentTarget.matches(':focus-visible'));
    } catch {
      // jsdom lacks :focus-visible — assume visible focus rather than lose the ring.
      setFocusVisible(true);
    }
  }, []);

  const handleMarkAllRead = useCallback((): void => {
    if (safeCount === 0) return;
    markAllRead();
    announce('All notifications marked as read.');
  }, [markAllRead, safeCount]);

  const triggerLabel = isLoading
    ? 'Notifications, loading'
    : isPollingDegraded
      ? `Notifications, connection issue${safeCount > 0 ? `, ${safeCount} unread` : ''}`
      : safeCount > 0
        ? `Notifications, ${safeCount} unread`
        : 'Notifications, no new notifications';

  const wrapperClass = cx('features-notification-bell', className);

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

  const panelStyle: CSSProperties = {
    background: 'var(--color-surface-raised)',
    border: '1px solid var(--color-border)',
    borderRadius: 'var(--radius-lg)',
    boxShadow: 'var(--shadow-lg)',
    boxSizing: 'border-box',
    maxHeight: PANEL_MAX_HEIGHT,
    opacity: entered ? 1 : 0,
    overflowY: 'auto',
    overscrollBehavior: 'contain',
    position: 'absolute',
    right: 0,
    top: 'calc(100% + var(--space-2))',
    transform: entered ? 'translateY(0) scale(1)' : 'translateY(-8px) scale(0.98)',
    transformOrigin: 'top right',
    transition: reducedMotion
      ? 'none'
      : 'opacity var(--transition-fast), transform var(--transition-fast)',
    width: 'min(360px, calc(100vw - var(--space-8)))',
    zIndex: 'var(--z-dropdown)',
  };

  return (
    <div
      aria-busy={isPolling}
      className={wrapperClass}
      ref={wrapperRef}
      style={{ display: 'inline-flex', position: 'relative' }}
    >
      <button
        aria-controls={PANEL_ID}
        aria-expanded={open}
        aria-haspopup="true"
        aria-label={triggerLabel}
        className="features-notification-bell__trigger"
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
        <BellIcon reducedMotion={reducedMotion} ringing={!reducedMotion && safeCount > 0 && !open} />
        <span
          aria-hidden="true"
          className="features-notification-bell__badge"
          style={{
            ...BADGE_BASE,
            opacity: safeCount > 0 ? 1 : 0,
            transform: safeCount > 0 ? 'scale(1)' : 'scale(0)',
            transition: reducedMotion
              ? 'none'
              : 'transform var(--transition-fast), opacity var(--transition-fast)',
          }}
        >
          {safeCount > BADGE_CAP ? `${BADGE_CAP}+` : safeCount}
        </span>
      </button>

      {open && (
        <div
          aria-label="Notification feed"
          className="features-notification-bell__panel"
          id={PANEL_ID}
          ref={panelRef}
          role="region"
          style={panelStyle}
          tabIndex={-1}
        >
          <div
            className="features-notification-bell__header"
            style={{
              alignItems: 'flex-start',
              background: 'var(--color-surface-raised)',
              borderBottom: '1px solid var(--color-border)',
              display: 'flex',
              gap: 'var(--space-3)',
              justifyContent: 'space-between',
              padding: 'var(--space-3) var(--space-4)',
              position: 'sticky',
              top: 0,
              zIndex: 1,
            }}
          >
            <span style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-1)' }}>
              <span
                style={{
                  color: 'var(--color-ink)',
                  fontFamily: 'var(--font-sans)',
                  fontSize: 'var(--text-sm)',
                  fontWeight: 'var(--font-semibold)',
                  lineHeight: 'var(--leading-tight)',
                }}
              >
                Notifications
              </span>
              {isPollingDegraded ? (
                <span
                  className="features-notification-bell__degraded"
                  style={{
                    alignItems: 'center',
                    color: 'var(--color-ink-muted)',
                    display: 'flex',
                    flexWrap: 'wrap',
                    fontSize: 'var(--text-xs)',
                    gap: 'var(--space-2)',
                    lineHeight: 'var(--leading-normal)',
                  }}
                >
                  <Badge size="sm" state="stale" />
                  {/* Generic by design: a server error body never reaches the DOM (CWE-209). */}
                  Unable to fetch new notifications — retrying.
                </span>
              ) : (
                lastPolledAt !== null && (
                  <span
                    className="features-notification-bell__freshness"
                    style={{
                      color: 'var(--color-ink-muted)',
                      fontFamily: 'var(--font-sans)',
                      fontSize: 'var(--text-xs)',
                      lineHeight: 'var(--leading-normal)',
                    }}
                  >
                    {`Updated ${formatRelativeUTC(lastPolledAt, now)}`}
                  </span>
                )
              )}
            </span>
            <button
              aria-disabled={safeCount === 0}
              aria-label="Mark all notifications as read"
              className="features-notification-bell__mark-all"
              disabled={safeCount === 0}
              ref={markAllRef}
              style={{
                background: 'transparent',
                border: '1px solid transparent',
                borderRadius: 'var(--radius-md)',
                boxSizing: 'border-box',
                color: safeCount === 0 ? 'var(--color-disabled)' : 'var(--color-primary)',
                cursor: safeCount === 0 ? 'not-allowed' : 'pointer',
                fontFamily: 'var(--font-sans)',
                fontSize: 'var(--text-xs)',
                fontWeight: 'var(--font-medium)',
                minHeight: 'var(--touch-target)',
                padding: 'var(--space-2) var(--space-3)',
                transition: reducedMotion ? 'none' : 'background-color var(--transition-fast)',
              }}
              type="button"
              onClick={handleMarkAllRead}
            >
              Mark all read
            </button>
          </div>

          {isLoading ? (
            <div
              aria-busy="true"
              className="features-notification-bell__skeleton"
              role="status"
              style={{ display: 'flex', flexDirection: 'column' }}
            >
              <span className="sr-only">Loading notifications…</span>
              {[0, 1, 2].map((row) => (
                <div
                  aria-hidden="true"
                  key={row}
                  style={{
                    alignItems: 'center',
                    borderBottom: '1px solid var(--color-border)',
                    display: 'flex',
                    gap: 'var(--space-3)',
                    minHeight: '60px',
                    opacity: 0.7 - row * 0.15,
                    padding: 'var(--space-3) var(--space-4)',
                  }}
                >
                  <span
                    style={{
                      background: 'var(--color-skeleton)',
                      borderRadius: 'var(--radius-full)',
                      flexShrink: 0,
                      height: '16px',
                      width: '16px',
                    }}
                  />
                  <span
                    style={{
                      background: 'var(--color-skeleton)',
                      borderRadius: 'var(--radius-sm)',
                      flex: 1,
                      height: '12px',
                    }}
                  />
                  <span
                    style={{
                      background: 'var(--color-skeleton)',
                      borderRadius: 'var(--radius-sm)',
                      flexShrink: 0,
                      height: '10px',
                      width: '44px',
                    }}
                  />
                </div>
              ))}
            </div>
          ) : !hasItems ? (
            <EmptyState
              className="features-notification-bell__empty"
              description="New report events — approvals, review requests and completed generations — appear here."
              icon={<BellOffIcon />}
              title="You're all caught up"
            />
          ) : (
            <ul
              aria-label="Recent notifications"
              className="features-notification-bell__list"
              role="list"
              style={{ listStyle: 'none', margin: 0, padding: 0 }}
            >
              {visibleItems.map((item) => {
                const presentation =
                  EVENT_PRESENTATION[item.event_type] ?? FALLBACK_EVENT_PRESENTATION;
                const message = bounded(item.message, MAX_MESSAGE_CHARS);
                const relative = formatRelativeUTC(item.created_at_utc, now);
                const href = buildTargetHref(item.report_id);
                const unread = item.read !== true;
                const accessibleName = `${unread ? 'Unread: ' : ''}${presentation.label}. ${message}. ${relative}`;

                const rowChildren = (
                  <>
                    <span
                      aria-hidden="true"
                      className="features-notification-bell__dot"
                      style={{
                        background: unread ? 'var(--color-primary)' : 'transparent',
                        borderRadius: 'var(--radius-full)',
                        flexShrink: 0,
                        height: '8px',
                        width: '8px',
                      }}
                    />
                    <span
                      aria-hidden="true"
                      className="features-notification-bell__event-icon"
                      style={{ color: presentation.color, display: 'inline-flex', flexShrink: 0 }}
                    >
                      {presentation.icon}
                    </span>
                    <span style={{ display: 'flex', flexDirection: 'column', minWidth: 0 }}>
                      <span
                        style={{
                          color: unread ? 'var(--color-ink)' : 'var(--color-ink-muted)',
                          fontFamily: 'var(--font-sans)',
                          fontSize: 'var(--text-sm)',
                          fontWeight: unread ? 'var(--font-semibold)' : 'var(--font-medium)',
                          lineHeight: 'var(--leading-tight)',
                          overflowWrap: 'break-word',
                        }}
                      >
                        {presentation.label}
                      </span>
                      {message !== '' && (
                        <span
                          style={{
                            color: 'var(--color-ink-muted)',
                            fontFamily: 'var(--font-sans)',
                            fontSize: 'var(--text-sm)',
                            fontWeight: 'var(--font-normal)',
                            lineHeight: 'var(--leading-normal)',
                            overflowWrap: 'break-word',
                          }}
                        >
                          {message}
                        </span>
                      )}
                    </span>
                    <time
                      dateTime={item.created_at_utc}
                      style={{
                        color: 'var(--color-ink-muted)',
                        flexShrink: 0,
                        fontFamily: 'var(--font-sans)',
                        fontSize: 'var(--text-xs)',
                        lineHeight: 'var(--leading-normal)',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {relative}
                    </time>
                  </>
                );

                const rowStyle: CSSProperties = {
                  ...ITEM_BASE,
                  background: unread ? 'var(--color-surface-sunken)' : 'transparent',
                  borderColor: unread ? 'var(--color-primary)' : 'transparent',
                };

                return (
                  <li className="features-notification-bell__item" key={item.id}>
                    {href === null ? (
                      <div
                        aria-label={accessibleName}
                        className="features-notification-bell__row"
                        data-unread={unread}
                        role="group"
                        style={rowStyle}
                      >
                        {rowChildren}
                      </div>
                    ) : (
                      <a
                        aria-label={accessibleName}
                        className="features-notification-bell__row"
                        data-unread={unread}
                        href={href}
                        rel="noopener noreferrer"
                        style={rowStyle}
                        onClick={() => markRead(item.id)}
                      >
                        {rowChildren}
                      </a>
                    )}
                  </li>
                );
              })}
            </ul>
          )}

          {hasItems && !isLoading && (
            <a
              className="features-notification-bell__view-all"
              href={NOTIFICATION_CENTER_HREF}
              rel="noopener noreferrer"
              style={{
                alignItems: 'center',
                borderTop: '1px solid var(--color-border)',
                boxSizing: 'border-box',
                color: 'var(--color-primary)',
                display: 'flex',
                fontFamily: 'var(--font-sans)',
                fontSize: 'var(--text-sm)',
                fontWeight: 'var(--font-medium)',
                justifyContent: 'center',
                minHeight: 'var(--touch-target)',
                padding: 'var(--space-3) var(--space-4)',
                textDecoration: 'none',
              }}
            >
              View all notifications
            </a>
          )}
        </div>
      )}
    </div>
  );
}

export default NotificationBell;
