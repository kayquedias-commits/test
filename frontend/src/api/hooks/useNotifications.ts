/**
 * Poll-backed notification feed hook (capability #21; no WebSocket/SSE exists — §4.3).
 *
 * Owns everything `notificationsSlice` deliberately refuses to hold: the
 * polling cadence (fast while a generation job is active, slow baseline when
 * idle), exponential backoff on 429/5xx via `utils/backoff.ts`, the
 * abort-on-unmount behaviour, and every error surface the slice renders blind
 * (per its own header contract). Diff/dedup and the bounded toast queue live
 * in the slice (`setItems` computes `pendingToastIds`, capped at 3, and skips
 * the toast-free first population) — this hook drains that queue and maps
 * `event_type` to client-owned copy before publishing to `toastBus`.
 *
 * Polling self-protection:
 * - 401/403 stops the loop outright (never backoff-retries an invalid token);
 *   the session layer owns re-auth with navigation-context preservation.
 * - 429/5xx extends the next interval via `computeBackoff` (its 30s policy cap
 *   bounds the ceiling); any success resets the failure counter.
 * - `document.visibilityState === 'hidden'` pauses scheduling; becoming
 *   visible triggers an immediate catch-up poll instead of waiting out the
 *   timer (background-tab hammering guard).
 * - Unmount aborts the in-flight request and clears the pending timer, so no
 *   state update or spurious "new notification" toast can land after
 *   navigation.
 *
 * @security Toast copy comes exclusively from the static `NOTIFICATION_TOAST_COPY`
 * map keyed by `event_type` — the server's untrusted `message` field never
 * reaches the toast payload (CWE-79 posture; feed rendering stays with the
 * framework-escaping consumers). Mutations go through `api/notifications.ts`
 * only (auth/CSRF headers live there); no raw fetch from this file.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { listNotifications, markRead as markReadRequest } from '@/api/notifications';
import {
  drainPendingToasts,
  useGenerationStore,
  useNotificationsStore,
  selectUnreadCount,
} from '@/app/store';
import { toastBus } from '@/components/ui/Toast';
import type { ToastPayload, ToastTone } from '@/components/ui/Toast';
import type { NotificationItem } from '@/types/api';
import { computeBackoff } from '@/utils/backoff';

/** Active-job poll: completion must surface within one cycle of the server's 200 (Nielsen #1, Doherty). */
const POLL_FAST_MS = 3000;
/** Idle baseline: respects the 200 GET/min rate budget while keeping approval-request latency < 1 min. */
const POLL_SLOW_MS = 30000;
const BACKOFF_BASE_MS = 2000;
/** Consecutive failures before the bell may surface its "may be delayed" indicator. */
const DEGRADED_FAILURE_THRESHOLD = 3;

const ACTIVE_GENERATION_STATUSES: ReadonlySet<string> = new Set([
  'submitting',
  'queued',
  'running',
]);

/**
 * High-salience event types get a toast; anything absent from this map is
 * low-salience (badge-only). Copy is client-owned so no server-controlled
 * string ever enters the live region, and opaque report references only —
 * never financial figures, entity names, or periods (§6.10).
 */
const NOTIFICATION_TOAST_COPY: Readonly<Record<string, Pick<ToastPayload, 'tone' | 'title'>>> =
  Object.freeze({
    job_completed: { tone: 'success' as ToastTone, title: 'Report generation complete' },
    approval_requested: { tone: 'info' as ToastTone, title: 'A report is awaiting your review' },
    approval_received: { tone: 'success' as ToastTone, title: 'Your report was approved' },
    generation_failed: { tone: 'error' as ToastTone, title: 'Report generation failed' },
  });

/**
 * Next poll delay: baseline/fast on success, slow-baseline-shifted exponential
 * backoff after failures. `failures` is the post-increment count (>= 1).
 */
function pollDelayMs(failures: number, hasActiveJob: boolean): number {
  if (failures <= 0) return hasActiveJob ? POLL_FAST_MS : POLL_SLOW_MS;
  return POLL_SLOW_MS + computeBackoff(failures - 1, { baseMs: BACKOFF_BASE_MS });
}

// Structural duck-type against ApiError (same shape utils/backoff.ts relies
// on); importing @/api/client directly would break the layering contract.
function statusOf(err: unknown): number | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const { status } = err as { status?: unknown };
  return typeof status === 'number' ? status : undefined;
}

function isAuthFailure(err: unknown): boolean {
  const status = statusOf(err);
  return status === 401 || status === 403;
}

/**
 * Rolls back one optimistic mark-read after a failed request. Guarded on
 * `read === true` so a double rollback can never over-increment the badge.
 */
function rollbackUnread(id: string): void {
  const { items, unreadCount, locallyReadIds } = useNotificationsStore.getState();
  const target = items.find((item) => item.id === id);
  if (!target || !target.read) return;
  useNotificationsStore.setState({
    items: items.map((item) => (item.id === id ? { ...item, read: false } : item)),
    unreadCount: unreadCount + 1,
    locallyReadIds: new Set([...locallyReadIds].filter((seen) => seen !== id)),
  });
}

/** Sends one mark-read and rolls back its optimistic decrement if the server rejects it. */
function submitMarkRead(id: string): void {
  void markReadRequest(id).catch((err: unknown) => {
    rollbackUnread(id);
    if (import.meta.env.DEV && !isAuthFailure(err)) {
      console.warn('[useNotifications] markRead failed; badge rolled back', statusOf(err));
    }
  });
}

export interface UseNotificationsResult {
  /** Newest-first feed snapshot, server order preserved verbatim. */
  notifications: NotificationItem[];
  /** Atomic unread badge count (display cap 99+ is the bell component's concern). */
  unreadCount: number;
  /** True until the very first poll settles this session. */
  isLoading: boolean;
  /** True while a poll is in flight — drives `aria-busy` on the bell container. */
  isPolling: boolean;
  /** >= 3 consecutive 429/5xx cycles: "notifications may be delayed" indicator. */
  isPollingDegraded: boolean;
  /** Last poll error for the dropdown's inline retry prompt; null while healthy. */
  error: Error | null;
  /** Current effective poll interval (ms) — debug/freshness-tooltip surface. */
  pollIntervalMs: number;
  /** Opaque report id of the newest `job_completed` event, for stepper coupling. */
  lastCompletedReportId: string | null;
  /** Optimistic per-item dismiss with rollback. */
  markRead: (id: string) => void;
  /** Optimistic bulk dismiss (composed over per-item endpoint) with per-item rollback. */
  markAllRead: () => void;
}

/**
 * Bell-badge + toast-host driver: polls the notification feed, publishes each
 * new high-salience entry to `toastBus` exactly once (dedup is owned by the
 * slice's bounded `pendingToastIds` queue), and exposes optimistic mark-read
 * mutations. Badge/toast visuals live in the consuming components.
 */
export function useNotifications(): UseNotificationsResult {
  const notifications = useNotificationsStore((state) => state.items);
  const unreadCount = useNotificationsStore(selectUnreadCount);

  const [isLoading, setIsLoading] = useState(true);
  const [isPolling, setIsPolling] = useState(false);
  const [isPollingDegraded, setIsPollingDegraded] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const [pollIntervalMs, setPollIntervalMs] = useState(POLL_SLOW_MS);

  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    let cancelled = false;
    let failures = 0;
    let stoppedForAuth = false;
    let timer: number | undefined;

    const hasActiveJob = (): boolean =>
      ACTIVE_GENERATION_STATUSES.has(useGenerationStore.getState().status);

    const safeSet = (patch: () => void): void => {
      if (!cancelled && mountedRef.current) patch();
    };

    const schedule = (failuresNow: number): void => {
      const delay = pollDelayMs(failuresNow, hasActiveJob());
      safeSet(() => setPollIntervalMs(delay));
      timer = window.setTimeout(() => void run(), delay);
    };

    async function run(): Promise<void> {
      if (cancelled || controller.signal.aborted) return;
      safeSet(() => setIsPolling(true));
      try {
        const page = await listNotifications({ signal: controller.signal });
        if (cancelled || controller.signal.aborted) return;
        failures = 0;
        useNotificationsStore.getState().setItems(page.items);
        // Drain-once resolves the queued ids and clears the queue atomically,
        // which is the exactly-once guarantee: a re-served snapshot never
        // re-enqueues, so a re-served event never re-toasts.
        for (const item of drainPendingToasts()) {
          const copy = NOTIFICATION_TOAST_COPY[item.event_type];
          if (!copy) continue; // Low-salience: badge count only, no interruption.
          toastBus.push({ ...copy, id: `notification-${item.id}` });
        }
        safeSet(() => {
          setError(null);
          setIsPollingDegraded(false);
          setIsLoading(false);
        });
        schedule(0);
      } catch (err) {
        if (cancelled || controller.signal.aborted) return;
        if (isAuthFailure(err)) {
          // Never retry an invalid token: stop the loop and let the session
          // layer drive re-auth with preserved navigation context.
          stoppedForAuth = true;
          safeSet(() => setError(err instanceof Error ? err : new Error('Access restricted')));
          return;
        }
        failures += 1;
        safeSet(() => {
          setError(err instanceof Error ? err : new Error('Unable to load notifications'));
          setIsPollingDegraded(failures >= DEGRADED_FAILURE_THRESHOLD);
          setIsLoading(false);
        });
        schedule(failures);
      } finally {
        safeSet(() => setIsPolling(false));
      }
    }

    const onVisibilityChange = (): void => {
      if (typeof document === 'undefined') return;
      if (document.visibilityState === 'hidden') {
        if (timer !== undefined) {
          window.clearTimeout(timer);
          timer = undefined;
        }
        return;
      }
      if (stoppedForAuth || cancelled || timer === undefined) return;
      // Catch up on events missed while hidden instead of idling out the timer.
      window.clearTimeout(timer);
      timer = undefined;
      void run();
    };

    void run();
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onVisibilityChange);
    }

    return () => {
      cancelled = true;
      controller.abort();
      if (timer !== undefined) window.clearTimeout(timer);
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', onVisibilityChange);
      }
    };
  }, []);

  const markRead = useCallback((id: string): void => {
    const state = useNotificationsStore.getState();
    const target = state.items.find((item) => item.id === id);
    if (!target || target.read) return;
    // Synchronous optimistic dispatch (< 100 ms visual; INP budget) before any await.
    state.markRead(id);
    submitMarkRead(id);
  }, []);

  // Assumed: no bulk endpoint exists on api/notifications.ts, so mark-all is
  // composed over the per-item request with per-item rollback (partial success
  // keeps the other items read rather than flipping the whole batch back).
  const markAllRead = useCallback((): void => {
    const state = useNotificationsStore.getState();
    const ids = state.items.filter((item) => !item.read).map((item) => item.id);
    if (ids.length === 0) return;
    for (const id of ids) state.markRead(id);
    void Promise.allSettled(
      ids.map((id) => markReadRequest(id).catch(() => rollbackUnread(id))),
    );
  }, []);

  const lastCompletedReportId = useMemo(() => {
    const hit = notifications.find(
      (item) =>
        item.event_type === 'job_completed' &&
        typeof item.report_id === 'string' &&
        item.report_id !== '',
    );
    return hit?.report_id ?? null;
  }, [notifications]);

  return {
    notifications,
    unreadCount,
    isLoading,
    isPolling,
    isPollingDegraded,
    error,
    pollIntervalMs,
    lastCompletedReportId,
    markRead,
    markAllRead,
  };
}

export default useNotifications;
