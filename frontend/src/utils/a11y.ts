import type { KeyboardEventHandler } from 'react';

// SECURITY: static selector — never interpolate external values into it (CWE-74).
// Single source of truth for every focus surface (Modal, menus, tables, toasts).
export const FOCUSABLE_SELECTOR: string =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), ' +
  'textarea:not([disabled]), [href], [tabindex]:not([tabindex="-1"]), details, summary, ' +
  '[contenteditable="true"]';

type Politeness = 'polite' | 'assertive';

const POLITE_REGION_ID = 'sr-live-polite';
const ASSERTIVE_REGION_ID = 'sr-live-assertive';
const ANNOUNCE_CLEAR_MS = 1000;

const liveRegions = new Map<Politeness, HTMLElement>();
const clearTimers = new Map<Politeness, ReturnType<typeof setTimeout>>();
const activeTraps = new WeakMap<HTMLElement, () => void>();

function assertAttached(container: HTMLElement): void {
  if (!container || !container.isConnected) {
    throw new Error(
      'a11y: container must be a non-null element attached to the document.',
    );
  }
}

/**
 * Returns the focusable descendants of `container` in DOM order (WCAG 2.4.3),
 * excluding disabled controls (via the selector), hidden elements, and anything
 * inside an `[inert]` or `[aria-hidden="true"]` ancestor.
 */
export function getFocusable(container: HTMLElement): HTMLElement[] {
  assertAttached(container);
  const candidates = Array.from(
    container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
  );
  return candidates.filter((el) => {
    if (el.closest('[inert]') || el.closest('[aria-hidden="true"]')) {
      return false;
    }
    // getClientRects() is empty for display:none and detached nodes.
    if (el.getClientRects().length === 0) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 && rect.height === 0) {
      return false;
    }
    return getComputedStyle(el).visibility !== 'hidden';
  });
}

/**
 * Installs a Tab/Shift+Tab focus trap on `container`, moves initial focus to
 * `[data-autofocus]` ?? first focusable ?? the container itself, and returns an
 * idempotent cleanup for `useEffect` teardown. Consuming elements keep their
 * own visible focus-ring styles; this function never writes `outline`.
 */
export function trapFocus(container: HTMLElement): () => void {
  assertAttached(container);

  // Double-mount safety: a second trap on the same container replaces the first.
  activeTraps.get(container)?.();

  let rafId = 0;
  let removed = false;

  const focusables = getFocusable(container);
  const target =
    focusables.find((el) => el.hasAttribute('data-autofocus')) ??
    focusables[0] ??
    null;

  // Deferred one frame so the dialog's open transition has committed layout.
  rafId = requestAnimationFrame(() => {
    if (removed) {
      return;
    }
    if (target) {
      target.focus();
    } else {
      // Zero-focusable dialog: focus the container so focus can't escape to <body>.
      if (container.tabIndex < 0) {
        container.tabIndex = -1;
      }
      container.focus();
    }
  });

  const handleKeyDown = (event: KeyboardEvent): void => {
    if (event.key !== 'Tab') {
      return;
    }
    // Re-queried per keydown: focusables may load asynchronously while open.
    const items = getFocusable(container);
    if (items.length === 0) {
      event.preventDefault();
      container.focus();
      return;
    }
    const first = items[0];
    const last = items[items.length - 1];
    const active = document.activeElement;

    // Identity comparison (not index math) so wrapping survives DOM changes.
    if (!event.shiftKey && (active === last || active === container)) {
      event.preventDefault();
      first.focus();
    } else if (event.shiftKey && (active === first || active === container)) {
      event.preventDefault();
      last.focus();
    }
  };

  container.addEventListener('keydown', handleKeyDown);

  const cleanup = (): void => {
    if (removed) {
      return;
    }
    removed = true;
    container.removeEventListener('keydown', handleKeyDown);
    cancelAnimationFrame(rafId);
    activeTraps.delete(container);
  };

  activeTraps.set(container, cleanup);
  return cleanup;
}

/**
 * Captures the currently focused element (call before opening a dialog).
 * Returns null while nothing meaningful is focused (or during SSR), so
 * `returnFocus` never restores focus to <body>.
 */
export function captureActiveElement(): HTMLElement | null {
  if (typeof document === 'undefined') {
    return null;
  }
  const active = document.activeElement as HTMLElement | null;
  if (!active || active === document.body) {
    return null;
  }
  return active;
}

/**
 * Restores focus to a previously captured element (the dialog trigger).
 * Deferred one frame so a dialog exit transition cannot steal focus back,
 * and guarded because the target may have unmounted while the dialog was open.
 */
export function returnFocus(target: HTMLElement | null): void {
  if (typeof document === 'undefined' || !target || !target.isConnected) {
    return;
  }
  requestAnimationFrame(() => {
    try {
      target.focus();
    } catch {
      // Target detached between capture and restore; nothing to restore to.
    }
  });
}

/**
 * Returns a keydown handler giving a `role="button"` element native-control
 * parity: activates on Enter and Space only, without modifier keys, and only
 * when the event lands directly on `el` (nested controls don't bubble-activate
 * the parent). Consumers must still meet the 44x44px minimum touch target.
 */
export function onKeyActivate(
  el: HTMLElement,
  handler: (e: KeyboardEvent) => void,
): KeyboardEventHandler<HTMLElement> {
  return (event) => {
    if (event.target !== event.currentTarget || event.currentTarget !== el) {
      return;
    }
    // Don't hijack browser/app shortcuts (e.g. Ctrl+Enter submit).
    if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) {
      return;
    }
    if (event.key === 'Enter') {
      handler(event.nativeEvent);
    } else if (event.key === ' ' || event.key === 'Spacebar') {
      // Native <button> parity: Space must not scroll the page.
      event.preventDefault();
      handler(event.nativeEvent);
    }
  };
}

function getLiveRegion(politeness: Politeness): HTMLElement {
  const cached = liveRegions.get(politeness);
  if (cached?.isConnected) {
    return cached;
  }

  const id = politeness === 'polite' ? POLITE_REGION_ID : ASSERTIVE_REGION_ID;
  // Reuse an existing region so module re-init (HMR) never stacks duplicates.
  const region =
    document.getElementById(id) ?? document.createElement('div');

  region.id = id;
  region.setAttribute('aria-live', politeness);
  region.setAttribute('aria-atomic', 'true');
  region.classList.add('sr-only');

  // CSSOM property writes (not a style-attribute string) stay CSP-safe under
  // style-src 'self'; the sr-only class keeps the pattern design-system owned.
  region.style.position = 'fixed';
  region.style.width = '1px';
  region.style.height = '1px';
  region.style.padding = '0';
  region.style.margin = '-1px';
  region.style.overflow = 'hidden';
  region.style.clip = 'rect(0, 0, 0, 0)';
  region.style.clipPath = 'inset(50%)';
  region.style.whiteSpace = 'nowrap';
  region.style.borderStyle = 'none';

  if (!region.isConnected) {
    document.body.appendChild(region);
  }
  liveRegions.set(politeness, region);
  return region;
}

/**
 * Announces `message` to assistive technology via a lazily-created, reused
 * aria-live region (#sr-live-polite / #sr-live-assertive). Callers must pass
 * display-safe, user-facing text — never a raw API error body. The message is
 * written with textContent only (no HTML parsing, CWE-79) and cleared ~1s
 * later so a repeated identical message re-announces.
 */
export function announce(
  message: string,
  politeness: Politeness = 'polite',
): void {
  if (typeof document === 'undefined') {
    return;
  }
  // Runtime guard against widened callers passing unvetted politeness values.
  if (politeness !== 'polite' && politeness !== 'assertive') {
    return;
  }

  const region = getLiveRegion(politeness);

  const pending = clearTimers.get(politeness);
  if (pending !== undefined) {
    clearTimeout(pending);
    clearTimers.delete(politeness);
  }

  region.textContent = message;

  clearTimers.set(
    politeness,
    setTimeout(() => {
      region.textContent = '';
      clearTimers.delete(politeness);
    }, ANNOUNCE_CLEAR_MS),
  );
}

/**
 * True when any part of `el` intersects the viewport. Read-only: the consuming
 * component decides the scroll response (recommend `scrollIntoView({ block:
 * 'nearest' })` for virtualized-table focus).
 */
export function isVisibleInViewport(el: HTMLElement): boolean {
  if (typeof window === 'undefined') {
    return true;
  }
  const rect = el.getBoundingClientRect();
  return (
    rect.bottom > 0 &&
    rect.right > 0 &&
    rect.top < window.innerHeight &&
    rect.left < window.innerWidth
  );
}
