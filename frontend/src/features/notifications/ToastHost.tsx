/**
 * Global toast host — the application's single rendering outlet for transient
 * feedback. Subscribes to `toastBus` and renders the stack into a fixed,
 * portal-mounted region. Informational tones live inside `role="status"`
 * /`aria-live="polite"`, errors inside `role="alert"`/`aria-live="assertive"`;
 * they are separate regions so a burst of polite updates can never delay an
 * assertive error, and an error can never interrupt an in-progress polite
 * announcement.
 *
 * Zero business logic: bus -> viewport only. Producers publish through the bus
 * and never import this file. Payload text is rendered exclusively as JSX text
 * children by the Toast atom (clamped here as defense-in-depth); nothing is
 * inserted as HTML, and no dismiss path performs a network request.
 *
 * Mount exactly once, from the App shell — duplicate hosts would create
 * competing live regions and announcement races.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  MouseEvent as ReactMouseEvent,
  PointerEvent as ReactPointerEvent,
  ReactElement,
} from 'react';
import { createPortal } from 'react-dom';

import { Toast, toastBus } from '../../components/ui/Toast';
import type { ToastPayload } from '../../components/ui/Toast';
import {
  FOCUSABLE_SELECTOR,
  captureActiveElement,
  returnFocus,
} from '../../utils/a11y';

type ToastItem = ToastPayload & { id: string };

interface PositionedToast {
  payload: ToastItem;
  isExiting: boolean;
}

const VISIBLE_STACK_CAP = 3;
const EXIT_ANIMATION_MS = 200;
const MAX_MESSAGE_CHARS = 280;
const PORTAL_TARGET_ID = 'toast-host-root';
const HOST_STYLE_ID = 'toast-host-styles';

// Producers cap copy upstream; the host re-clamps so a widened contract can
// never inject an unbounded string into the viewport (layout-shift guard too).
function clampText(value: string): string {
  if (value.length <= MAX_MESSAGE_CHARS) {
    return value;
  }
  return `${value.slice(0, MAX_MESSAGE_CHARS)}…`;
}

function withId(payload: ToastPayload): payload is ToastItem {
  return typeof payload.id === 'string';
}

function dedupeById(items: PositionedToast[]): PositionedToast[] {
  const seen = new Set<string>();
  return items.filter((item) => {
    if (seen.has(item.payload.id)) {
      return false;
    }
    seen.add(item.payload.id);
    return true;
  });
}

/**
 * Caps the visible stack, newest first. Errors are never grouped or displaced:
 * an overflow toast is only ever an informational one. Total DOM stays bounded
 * by the bus's own MAX_CONCURRENT_TOASTS ceiling.
 */
function applyStackCap(items: PositionedToast[]): {
  visible: PositionedToast[];
  hiddenByCap: number;
} {
  const groupable = items.filter((item) => item.payload.tone !== 'error');
  const overflow = groupable.slice(
    0,
    Math.max(0, groupable.length - VISIBLE_STACK_CAP),
  );
  if (overflow.length === 0) {
    return { visible: items, hiddenByCap: 0 };
  }
  const hiddenIds = new Set(overflow.map((item) => item.payload.id));
  return {
    visible: items.filter((item) => !hiddenIds.has(item.payload.id)),
    hiddenByCap: hiddenIds.size,
  };
}

const HOST_CSS_RULES: readonly string[] = [
  '.toast-host { position: fixed; z-index: 50; top: 16px; right: 16px; left: 16px; display: flex; flex-direction: column; gap: 8px; pointer-events: none; }',
  '.toast-host__region { display: flex; flex-direction: column; pointer-events: none; }',
  '.toast-host__region:focus-visible { outline: 2px solid #b91c1c; outline-offset: 8px; border-radius: 12px; }',
  '.toast-host__list { display: flex; flex-direction: column-reverse; gap: 8px; margin: 0; padding: 0; list-style: none; pointer-events: none; }',
  '.toast-host__group { display: flex; gap: 8px; pointer-events: none; }',
  '.toast-host__counter { pointer-events: auto; min-width: 44px; min-height: 44px; padding: 8px 16px; border: 1px solid #d1d5db; border-radius: 9999px; background-color: #f3f4f6; color: #1f2937; font-size: 14px; font-weight: 500; line-height: 1.25; cursor: pointer; transition: background-color 150ms ease-out, color 150ms ease-out; }',
  '.toast-host__counter:hover { background-color: #e5e7eb; color: #111827; }',
  '.toast-host__counter:focus-visible { outline: 2px solid #1d4ed8; outline-offset: 2px; }',
  '.ui-toast { pointer-events: auto; box-sizing: border-box; width: 100%; max-width: 420px; margin-left: auto; margin-right: auto; display: grid; grid-template-columns: auto minmax(0, 1fr) auto; align-items: start; gap: 12px; padding: 16px 24px; background-color: #ffffff; border-width: 1px; border-style: solid; border-color: #e5e7eb; border-left-width: 3px; border-left-color: #2563eb; border-radius: 12px; box-shadow: 0 10px 15px -3px rgba(0, 0, 0, 0.1), 0 4px 6px -2px rgba(0, 0, 0, 0.05); }',
  '.ui-toast__icon { display: inline-flex; align-items: center; justify-content: center; color: #1d4ed8; }',
  '.ui-toast__icon-svg { display: block; }',
  '.ui-toast__body { min-width: 0; }',
  '.ui-toast__title { margin: 0; font-size: 14px; font-weight: 600; line-height: 1.25; overflow-wrap: anywhere; }',
  '.ui-toast__description { margin: 4px 0 0; font-size: 14px; font-weight: 400; line-height: 1.5; max-width: 38ch; overflow-wrap: anywhere; }',
  '.ui-toast__action { margin-top: 8px; min-height: 44px; padding: 10px 0; background-color: transparent; border-width: 0; color: #1d4ed8; font-size: 14px; font-weight: 500; text-decoration: underline; text-align: left; cursor: pointer; transition: color 150ms ease-out; }',
  '.ui-toast__action:hover { color: #1e3a8a; }',
  '.ui-toast__action:focus-visible { outline: 2px solid #1d4ed8; outline-offset: 2px; border-radius: 4px; }',
  '.ui-toast__dismiss { display: inline-flex; align-items: center; justify-content: center; min-width: 44px; min-height: 44px; padding: 0; background-color: transparent; border-width: 0; border-radius: 9999px; color: #4b5563; cursor: pointer; transition: background-color 150ms ease-out, color 150ms ease-out; }',
  '.ui-toast__dismiss:hover { background-color: rgba(31, 41, 55, 0.08); color: #1f2937; }',
  '.ui-toast__dismiss:focus-visible { outline: 2px solid #1d4ed8; outline-offset: 2px; background-color: #e5e7eb; color: #1f2937; }',
  '.ui-toast__dismiss-icon { display: block; }',
  '.ui-toast--info { border-left-color: #2563eb; }',
  '.ui-toast--success { background-color: #f0fdf4; border-color: #bbf7d0; border-left-color: #16a34a; color: #14532d; }',
  '.ui-toast--success .ui-toast__icon { color: #15803d; }',
  '.ui-toast--success .ui-toast__action { color: #15803d; }',
  '.ui-toast--warning { background-color: #fffbeb; border-color: #fde68a; border-left-color: #d97706; color: #78350f; }',
  '.ui-toast--warning .ui-toast__icon { color: #b45309; }',
  '.ui-toast--warning .ui-toast__action { color: #92400e; }',
  '.ui-toast--error { background-color: #fef2f2; border-color: #fecaca; border-left-color: #dc2626; color: #7f1d1d; }',
  '.ui-toast--error .ui-toast__icon { color: #b91c1c; }',
  '.ui-toast--error .ui-toast__action { color: #b91c1c; }',
  '.ui-toast--enter { animation: toast-enter-top 250ms cubic-bezier(0.16, 1, 0.3, 1) both; }',
  '.ui-toast--exit { animation: toast-exit-up 200ms ease-in both; }',
  '@keyframes toast-enter-top { from { opacity: 0; transform: translateY(-16px); } to { opacity: 1; transform: translateY(0); } }',
  '@keyframes toast-enter-bottom { from { opacity: 0; transform: translateY(16px); } to { opacity: 1; transform: translateY(0); } }',
  '@keyframes toast-exit-up { from { opacity: 1; transform: translateY(0); } to { opacity: 0; transform: translateY(-16px); } }',
  '@keyframes toast-exit-right { from { opacity: 1; transform: translateX(0); } to { opacity: 0; transform: translateX(100%); } }',
  '@media (min-width: 768px) { .toast-host { top: auto; right: 24px; bottom: 24px; left: auto; max-width: 420px; align-items: flex-end; } .toast-host__list { flex-direction: column; } .toast-host__group { justify-content: flex-end; } .ui-toast--enter { animation-name: toast-enter-bottom; } .ui-toast--exit { animation-name: toast-exit-right; } }',
  '@media (min-width: 1024px) { .toast-host { right: 32px; bottom: 32px; } }',
  '@media (prefers-reduced-motion: reduce) { .ui-toast--enter, .ui-toast--exit { animation: none; } .ui-toast--exit { opacity: 0; } .ui-toast__action, .ui-toast__dismiss, .toast-host__counter { transition: none; } }',
];

/**
 * Injects the host stylesheet once, through CSSOM (`insertRule`) rather than a
 * <style> text node: CSP `style-src 'self'` blocks inline style text but does
 * not apply to CSSOM writes. Rules are static literals only.
 */
function injectHostStyles(hostRoot: HTMLElement): void {
  if (typeof document === 'undefined' || document.getElementById(HOST_STYLE_ID)) {
    return;
  }
  const styleElement = document.createElement('style');
  styleElement.id = HOST_STYLE_ID;
  hostRoot.appendChild(styleElement);

  const sheet = styleElement.sheet;
  if (!sheet) {
    return;
  }
  HOST_CSS_RULES.forEach((rule, index) => {
    try {
      sheet.insertRule(rule, index);
    } catch {
      // A malformed rule is skipped by the browser; the rest still apply.
    }
  });
}

/**
 * Portal anchor in <body>. Plain element created with createElement — never
 * insertAdjacentHTML or an innerHTML string.
 */
function getPortalTarget(): HTMLElement | null {
  if (typeof document === 'undefined') {
    return null;
  }
  const existing = document.getElementById(PORTAL_TARGET_ID);
  if (existing instanceof HTMLElement) {
    injectHostStyles(existing);
    return existing;
  }
  const target = document.createElement('div');
  target.id = PORTAL_TARGET_ID;
  document.body.appendChild(target);
  injectHostStyles(target);
  return target;
}

/**
 * Renders the toast bus into the viewport. Sole producer/consumer boundary for
 * transient feedback; emits nothing itself.
 */
export function ToastHost(): ReactElement | null {
  const [portalTarget, setPortalTarget] = useState<HTMLElement | null>(null);
  const [snapshot, setSnapshot] = useState<readonly ToastPayload[]>([]);
  const [exiting, setExiting] = useState<readonly ToastItem[]>([]);
  // Toasts the bus removed while the tab was backgrounded: held on screen so a
  // hidden tab never silently consumes feedback, then exited on foreground.
  const [held, setHeld] = useState<readonly ToastItem[]>([]);
  const [evictedCount, setEvictedCount] = useState(0);

  const knownIdsRef = useRef(new Set<string>());
  const lastPayloadRef = useRef(new Map<string, ToastItem>());
  const triggerByToastRef = useRef(new Map<string, HTMLElement | null>());
  const requestedRemovalRef = useRef(new Set<string>());
  const exitingIdsRef = useRef(new Set<string>());
  const heldIdsRef = useRef(new Set<string>());
  const exitTimersRef = useRef(new Map<string, ReturnType<typeof setTimeout>>());
  const pendingAutoDismissRef = useRef(new Set<string>());
  const manualInteractionRef = useRef(new Set<string>());
  const hoveredIdRef = useRef<string | null>(null);
  const orderedIdsRef = useRef<readonly string[]>([]);
  const assertiveRegionRef = useRef<HTMLElement | null>(null);
  const prevErrorIdsRef = useRef(new Set<string>());

  useEffect(() => {
    setPortalTarget(getPortalTarget());
  }, []);

  useEffect(() => toastBus.subscribe(setSnapshot), []);

  useEffect(() => {
    const timers = exitTimersRef.current;
    return () => {
      timers.forEach((timer) => clearTimeout(timer));
      timers.clear();
    };
  }, []);

  const beginExit = useCallback((payload: ToastItem): void => {
    const id = payload.id;
    if (exitingIdsRef.current.has(id)) {
      return;
    }
    exitingIdsRef.current.add(id);
    heldIdsRef.current.delete(id);
    setHeld((prev) => prev.filter((item) => item.id !== id));
    setExiting((prev) =>
      prev.some((item) => item.id === id) ? prev : [...prev, payload],
    );

    const timer = setTimeout(() => {
      exitingIdsRef.current.delete(id);
      exitTimersRef.current.delete(id);
      setExiting((prev) => prev.filter((item) => item.id !== id));
      pendingAutoDismissRef.current.delete(id);
      if (hoveredIdRef.current === id) {
        hoveredIdRef.current = null;
      }
      const trigger = triggerByToastRef.current.get(id) ?? null;
      triggerByToastRef.current.delete(id);
      lastPayloadRef.current.delete(id);
      // Restores the publish-time trigger, or stays put when it is gone.
      // returnFocus never targets <body>: that would drop the user out of the
      // tab sequence (UI-spoofing / silent-focus-loss mitigation).
      returnFocus(trigger);
    }, EXIT_ANIMATION_MS);
    exitTimersRef.current.set(id, timer);
  }, []);

  useEffect(() => {
    const current = new Map<string, ToastItem>();
    snapshot.forEach((payload) => {
      if (withId(payload)) {
        current.set(payload.id, payload);
        lastPayloadRef.current.set(payload.id, payload);
      }
    });

    // Capture the publishing element so dismissal can hand focus back to it.
    current.forEach((_payload, id) => {
      if (!knownIdsRef.current.has(id) && !triggerByToastRef.current.has(id)) {
        triggerByToastRef.current.set(id, captureActiveElement());
      }
    });

    let evictedDelta = 0;
    Array.from(knownIdsRef.current).forEach((id) => {
      if (current.has(id) || exitingIdsRef.current.has(id) || heldIdsRef.current.has(id)) {
        return;
      }
      const payload = lastPayloadRef.current.get(id);
      // Removal nobody asked for is a bus FIFO eviction or a dismiss-all: it
      // belongs to the collapsed overflow count, not to a user dismissal.
      if (!requestedRemovalRef.current.delete(id)) {
        evictedDelta += 1;
      }
      if (payload) {
        if (typeof document !== 'undefined' && document.hidden) {
          heldIdsRef.current.add(id);
          setHeld((prev) => [...prev, payload]);
        } else {
          beginExit(payload);
        }
      } else {
        triggerByToastRef.current.delete(id);
      }
    });

    if (evictedDelta > 0) {
      setEvictedCount((count) => count + evictedDelta);
    }
    if (current.size === 0) {
      setEvictedCount(0);
    }
    knownIdsRef.current = new Set(current.keys());
  }, [snapshot, beginExit]);

  useEffect(() => {
    if (typeof document === 'undefined') {
      return undefined;
    }
    const handleVisibility = (): void => {
      if (document.hidden) {
        return;
      }
      Array.from(heldIdsRef.current).forEach((id) => {
        const payload = lastPayloadRef.current.get(id);
        if (payload) {
          beginExit(payload);
        }
      });
    };
    document.addEventListener('visibilitychange', handleVisibility);
    return () => document.removeEventListener('visibilitychange', handleVisibility);
  }, [beginExit]);

  const liveItems = useMemo<PositionedToast[]>(
    () =>
      dedupeById([
        ...snapshot.filter(withId).map((payload) => ({ payload, isExiting: false })),
        ...held.map((payload) => ({ payload, isExiting: false })),
      ]),
    [snapshot, held],
  );

  const exitingItems = useMemo<PositionedToast[]>(
    () => dedupeById(exiting.map((payload) => ({ payload, isExiting: true }))),
    [exiting],
  );

  const { visible: visibleLive, hiddenByCap } = applyStackCap(liveItems);
  const allRendered = useMemo<PositionedToast[]>(() => {
    const visibleIds = new Set(visibleLive.map((item) => item.payload.id));
    return dedupeById([
      ...visibleLive,
      ...exitingItems.filter((item) => !visibleIds.has(item.payload.id)),
    ]);
  }, [visibleLive, exitingItems]);

  const politeItems = useMemo(
    () => allRendered.filter((item) => item.payload.tone !== 'error'),
    [allRendered],
  );
  const assertiveItems = useMemo(
    () => allRendered.filter((item) => item.payload.tone === 'error'),
    [allRendered],
  );

  const collapsedCount = hiddenByCap + evictedCount;
  const liveCount = liveItems.length;

  // Mirrors the rendered DOM order (polite region first, then assertive) so
  // Escape's index lookup resolves to the card the user is looking at.
  useEffect(() => {
    orderedIdsRef.current = [...politeItems, ...assertiveItems].map(
      (item) => item.payload.id,
    );
  }, [politeItems, assertiveItems]);

  // An assertive error should be reachable without Tab, but never at the cost
  // of stealing focus from an element the user is actively working in.
  useEffect(() => {
    if (typeof document === 'undefined') {
      return;
    }
    const errorIds = new Set(
      assertiveItems
        .filter((item) => !item.isExiting)
        .map((item) => item.payload.id),
    );
    const hasArrival = Array.from(errorIds).some(
      (id) => !prevErrorIdsRef.current.has(id),
    );
    prevErrorIdsRef.current = errorIds;
    if (!hasArrival) {
      return;
    }
    const active = document.activeElement;
    if (active instanceof HTMLElement && active !== document.body) {
      let isInteractive = false;
      try {
        isInteractive = active.matches(FOCUSABLE_SELECTOR);
      } catch {
        isInteractive = true;
      }
      if (isInteractive) {
        return;
      }
    }
    assertiveRegionRef.current?.focus();
  }, [assertiveItems]);

  const requestDismiss = useCallback((id: string, source: 'auto' | 'manual') => {
    const isManual = source === 'manual' || manualInteractionRef.current.has(id);
    manualInteractionRef.current.delete(id);
    // Reading a financial label takes time: hold the toast while the pointer is
    // over it, and finish the dismissal on pointer-out.
    if (!isManual && hoveredIdRef.current === id) {
      pendingAutoDismissRef.current.add(id);
      return;
    }
    pendingAutoDismissRef.current.delete(id);
    requestedRemovalRef.current.add(id);
    toastBus.dismiss(id);
  }, []);

  const handleDismissAll = useCallback((): void => {
    liveItems.forEach((item) => {
      requestedRemovalRef.current.add(item.payload.id);
    });
    pendingAutoDismissRef.current.clear();
    manualInteractionRef.current.clear();
    hoveredIdRef.current = null;
    setEvictedCount(0);
    toastBus.dismissAll();
  }, [liveItems]);

  useEffect(() => {
    if (typeof document === 'undefined') {
      return undefined;
    }
    const handleKeyDown = (event: KeyboardEvent): void => {
      if (event.key !== 'Escape' || event.defaultPrevented) {
        return;
      }
      const target = event.target;
      // Modals, menus and text entry own Escape; never dismiss on their behalf.
      if (
        target instanceof Element &&
        target.closest(
          'dialog, [role="dialog"], [role="menu"], [role="listbox"], [role="combobox"], input, textarea, select',
        )
      ) {
        return;
      }
      const cards = Array.from(
        document.querySelectorAll(`#${PORTAL_TARGET_ID} .ui-toast`),
      );
      const focusedCard =
        document.activeElement instanceof Element
          ? document.activeElement.closest('.ui-toast')
          : null;
      const index = focusedCard ? cards.indexOf(focusedCard) : -1;
      const id =
        index >= 0
          ? orderedIdsRef.current[index]
          : orderedIdsRef.current[orderedIdsRef.current.length - 1];
      if (id) {
        requestDismiss(id, 'manual');
      }
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => document.removeEventListener('keydown', handleKeyDown);
  }, [requestDismiss]);

  const renderRegion = (items: readonly PositionedToast[]): ReactElement => {
    const toastIdFromNode = (node: EventTarget | null): string | null => {
      if (!(node instanceof Element)) {
        return null;
      }
      const card = node.closest('.ui-toast');
      if (!card || !card.parentElement) {
        return null;
      }
      const index = Array.from(card.parentElement.children).indexOf(card);
      return items[index]?.payload.id ?? null;
    };

    return (
      <ul
        className="toast-host__list"
        onPointerOver={(event: ReactPointerEvent<HTMLElement>) => {
          const id = toastIdFromNode(event.target);
          if (id) {
            hoveredIdRef.current = id;
          }
        }}
        onPointerOut={(event: ReactPointerEvent<HTMLElement>) => {
          const stillHovered = toastIdFromNode(event.relatedTarget);
          if (stillHovered && stillHovered === hoveredIdRef.current) {
            return;
          }
          hoveredIdRef.current = null;
          const pending = Array.from(pendingAutoDismissRef.current);
          pendingAutoDismissRef.current.clear();
          pending.forEach((id) => requestDismiss(id, 'auto'));
        }}
        // Capture phase runs before the atom's own click handler, so a click
        // on a control inside the toast is recognised as user intent before
        // its timer callback could be mistaken for an auto-dismissal.
        onClickCapture={(event: ReactMouseEvent<HTMLElement>) => {
          const target = event.target;
          if (!(target instanceof Element)) {
            return;
          }
          const dismissControl = target.closest('.ui-toast__dismiss');
          const actionControl = target.closest('.ui-toast__action');
          if (!dismissControl && !actionControl) {
            return;
          }
          const id = toastIdFromNode(target);
          if (!id) {
            return;
          }
          manualInteractionRef.current.add(id);
          // Acting on the toast's CTA consumes it (Nielsen: user control —
          // the flow continues, the reminder does not linger).
          if (actionControl) {
            requestDismiss(id, 'manual');
          }
        }}
      >
        {items.map((item) => (
          <Toast
            key={item.payload.id}
            tone={item.payload.tone}
            title={clampText(item.payload.title)}
            description={
              item.payload.description
                ? clampText(item.payload.description)
                : undefined
            }
            action={item.payload.action}
            durationMs={item.payload.durationMs}
            isExiting={item.isExiting}
            onDismiss={() => requestDismiss(item.payload.id, 'auto')}
          />
        ))}
      </ul>
    );
  };

  return portalTarget
    ? createPortal(
        <div className="toast-host">
          <section
            className="toast-host__region toast-host__region--info"
            aria-label="Notifications"
            role="status"
            aria-live="polite"
            aria-atomic="false"
          >
            {renderRegion(politeItems)}
          </section>

          <section
            ref={assertiveRegionRef}
            className="toast-host__region toast-host__region--error"
            aria-label="Error notifications"
            role="alert"
            aria-live="assertive"
            aria-atomic="false"
            tabIndex={-1}
          >
            {renderRegion(assertiveItems)}
          </section>

          {collapsedCount > 0 || liveCount >= 2 ? (
            <div className="toast-host__group">
              <button
                type="button"
                className="toast-host__counter"
                onClick={handleDismissAll}
                aria-label={
                  collapsedCount > 0
                    ? `Clear ${collapsedCount} additional notification${
                        collapsedCount === 1 ? '' : 's'
                      } and the visible stack`
                    : `Clear all ${liveCount} notifications`
                }
              >
                {collapsedCount > 0 ? `+${collapsedCount} more` : 'Clear all'}
              </button>
            </div>
          ) : null}
        </div>,
        portalTarget,
      )
    : null;
}

export { ToastHost as default };
