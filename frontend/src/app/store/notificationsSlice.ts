/**
 * In-app notification feed + bell-badge unread count.
 *
 * Pure state module: no I/O, no timers, no DOM. The polled snapshot is pushed
 * in by `api/hooks/useNotifications.ts`, which owns the polling cadence, the
 * abort-on-unmount behaviour and every error surface (a 4xx from
 * `markNotificationRead` is the hook's message to render, never this slice's).
 *
 * Downstream contract: `unreadCount` is the announcement trigger — bind it via
 * `selectUnreadCount` to a `role="status"` / `aria-live="polite"` region so the
 * badge is spoken, and animate the 0 -> positive edge with a `transform: scale`
 * microinteraction (transform + opacity only). `lastPolledAt` drives the
 * "Updated Xs ago" / stale-feed hint; the threshold comparison is presentation,
 * deliberately not encoded here.
 */

import { create } from 'zustand';

import type { NotificationItem } from '@/types/api';

/**
 * Upper bound on retained items and pending toasts. Deliberately independent of
 * the payload length so a pathological snapshot cannot allocate unbounded
 * memory; must stay >= the notifications endpoint page size.
 */
const PAGE_CAP = 50;

/**
 * Miller's Law cap on simultaneous toasts. Overflow is silently absorbed into
 * the bell-badge count — still reachable via the feed, just not interrupted for.
 */
const PENDING_TOAST_CAP = 3;

interface NotificationsState {
  /**
   * Newest-first, server order preserved verbatim (never re-sorted client-side:
   * an item must not move when its read state changes). Render consumers MUST
   * use framework-native escaping for `message` / `report_id` — never
   * `dangerouslySetInnerHTML` / `innerHTML` on this data.
   */
  items: NotificationItem[];
  unreadCount: number;
  /** UTC ISO with `Z` suffix; `null` means "never polled this session". */
  lastPolledAt: string | null;
  /** Ids read locally between polls; keeps them read across in-flight snapshots. */
  locallyReadIds: Set<string>;
  /** Ids queued for `ToastHost`, drained once via `drainPendingToasts()`. */
  pendingToastIds: string[];
  setItems: (items: NotificationItem[]) => void;
  markRead: (id: string) => void;
  clear: () => void;
}

/**
 * Reconciles a polled snapshot into the feed.
 *
 * A race guard keyed to logout cannot live in this signature (`setItems` cannot
 * know which epoch its own response belongs to): the hook layer must abort or
 * discard in-flight polls when the session ends, otherwise a late response
 * repopulates the previous user's report references.
 *
 * All fields land in a single `set()` so a poll paints the badge and the feed in
 * one render — two writes would double-animate the badge.
 */
const setItems = (
  set: (partial: Partial<NotificationsState>) => void,
  get: () => NotificationsState,
  items: NotificationItem[],
): void => {
  const snapshot = (Array.isArray(items) ? items : []).slice(0, PAGE_CAP);
  const previous = get();

  const seenBefore = new Set(previous.items.map((item) => item.id));
  const firstPopulation = previous.lastPolledAt === null;
  const newIds = snapshot.filter((item) => !seenBefore.has(item.id)).map((item) => item.id);

  // Prune against the snapshot so the Set stays bounded by PAGE_CAP. An id that
  // has scrolled off the page is dropped; if the server later re-serves it as
  // unread, it is correctly counted as unread again.
  const snapshotIds = new Set(snapshot.map((item) => item.id));
  const locallyReadIds = new Set(
    [...previous.locallyReadIds].filter((id) => snapshotIds.has(id)),
  );

  // Locally-read wins over the snapshot's `read: false` — otherwise the item
  // visually flips back to unread on every poll until the server catches up.
  const reconciled = snapshot.map(
    (item) => (item.read || !locallyReadIds.has(item.id) ? item : { ...item, read: true }),
  );

  set({
    items: reconciled,
    unreadCount: Math.max(
      0,
      reconciled.filter((item) => !item.read).length,
    ),
    lastPolledAt: new Date().toISOString(),
    locallyReadIds,
    // Never toast the first snapshot after login: the user is arriving to a
    // backlog they cannot act on, and a wall of toasts wrecks the session start.
    pendingToastIds: firstPopulation ? [] : newIds.slice(0, PENDING_TOAST_CAP),
  });
};

export const useNotificationsStore = create<NotificationsState>()((set, get) => ({
  items: [],
  unreadCount: 0,
  lastPolledAt: null,
  locallyReadIds: new Set<string>(),
  pendingToastIds: [],

  setItems: (items: NotificationItem[]) => setItems(set, get, items),

  /**
   * Optimistic local read. The polling transport has no per-item acknowledgement,
   * so the next snapshot is authoritative and `locallyReadIds` carries the read
   * across the gap — do not "fix" this by adding a request here.
   *
   * Idempotent by the `item.read` guard: a double-invoked click/Enter handler
   * must not decrement the badge twice.
   */
  markRead: (id: string) => {
    if (typeof id !== 'string' || id === '') return;

    const { items, locallyReadIds, unreadCount } = get();
    const target = items.find((item) => item.id === id);
    if (!target || target.read) return;

    set({
      items: items.map((item) => (item.id === id ? { ...item, read: true } : item)),
      unreadCount: Math.max(0, unreadCount - 1),
      locallyReadIds: new Set(locallyReadIds).add(id),
    });
  },

  /** Wipe all notification state. MUST be called on every logout/session-end path. */
  clear: () => {
    set({
      items: [],
      unreadCount: 0,
      // Reset to null so the next user on this workstation gets the toast-free
      // first population instead of inheriting this session's polling history.
      lastPolledAt: null,
      locallyReadIds: new Set<string>(),
      pendingToastIds: [],
    });
  },
}));

/** Returns a primitive so the badge subscribes atomically and never re-renders on unrelated feed changes. */
export const selectUnreadCount = (state: NotificationsState): number => state.unreadCount;

/** Raw drain queue; prefer `drainPendingToasts()` in consumers. */
export const selectPendingToasts = (state: NotificationsState): string[] => state.pendingToastIds;

/**
 * Resolves queued ids to their items (the toast needs `message` and
 * `event_type`) and clears the queue in the same call, so a re-entrant render
 * cannot drain the same event twice. The second call returns `[]`.
 */
export function drainPendingToasts(): NotificationItem[] {
  const { pendingToastIds, items } = useNotificationsStore.getState();
  if (pendingToastIds.length === 0) return [];

  const byId = new Map(items.map((item) => [item.id, item]));
  const toasts = pendingToastIds
    .map((id) => byId.get(id))
    .filter((item): item is NotificationItem => item !== undefined);

  useNotificationsStore.setState({ pendingToastIds: [] });
  return toasts;
}
