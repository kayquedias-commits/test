// Typed endpoint module for the in-app notification feed (bell badge + toasts).
// Consumed only by the useNotifications hook — never by components directly.
// Auth, CSRF, X-Request-ID, 429 backoff and 401 re-auth are owned by apiClient.

import { apiClient, ApiError } from '@/api/client';
import { clampLimit } from '@/utils/pagination';
import type { NotificationItem, Page } from '@/types/api';

/** Bell-dropdown page size; kept within Miller's 7±2 so the feed needs no in-panel paging. */
const DEFAULT_FEED_LIMIT = 7;

// Opaque server-issued ids only — rejects traversal/scheme payloads before they
// reach the network (CWE-22/CWE-79 defence-in-depth; the backend stays authoritative).
const NOTIFICATION_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

export interface ListNotificationsParams {
  /** Opaque cursor from a prior `next_cursor`; pass-through, never decoded. */
  cursor?: string | null;
  limit?: number;
  signal?: AbortSignal;
}

/**
 * Fetches one page of notifications, newest-first, as a cursor envelope.
 * The caller owns polling cadence and aborts the signal on unmount.
 */
export async function listNotifications(
  params: ListNotificationsParams = {},
): Promise<Page<NotificationItem>> {
  const { cursor, limit = DEFAULT_FEED_LIMIT, signal } = params;
  const { data } = await apiClient.request<Page<NotificationItem>>('/notifications', {
    method: 'GET',
    query: { cursor: cursor ?? undefined, limit: clampLimit(limit) },
    ...(signal ? { signal } : {}),
  });
  return data;
}

/**
 * Marks one notification read. Idempotent server-side; a 404 (expired/deleted item
 * raced with a stale click) resolves silently so optimistic UI never shows a
 * false-error toast. 401/429 propagate — the client owns re-auth and backoff.
 */
export async function markRead(id: string, signal?: AbortSignal): Promise<void> {
  if (!NOTIFICATION_ID_PATTERN.test(id)) {
    throw new TypeError('Invalid notification id');
  }
  try {
    await apiClient.request<void>(`/notifications/${encodeURIComponent(id)}/read`, {
      method: 'POST',
      ...(signal ? { signal } : {}),
    });
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return;
    throw err;
  }
}
