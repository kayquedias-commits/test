/**
 * Single source of truth for cursor-pagination query construction and
 * page-size policy, shared by ReportHistoryPage, ReportTable, AuditLogPage,
 * UsersPage, GenerationLogsPage and CursorPaginator.
 *
 * Cursors are server-issued opaque tokens: the frontend never decodes, parses,
 * logs or renders them — it stores them as strings and passes them back
 * untouched. `clampLimit` is defence-in-depth against a UI bug sending an
 * absurd page size; the API layer remains the authoritative validator, so
 * client-side clamping must never be treated as a security control.
 */

import { useCallback, useState } from 'react';

import type { Page } from '@/types/api';

/** Allowed page sizes — the only values any screen may offer to the user. */
export const PAGE_SIZE_OPTIONS = [25, 50, 100] as const;

/** Page size selectable in the UI (one of {@link PAGE_SIZE_OPTIONS}). */
export type PageSize = (typeof PAGE_SIZE_OPTIONS)[number];

export const DEFAULT_PAGE_SIZE: PageSize = 50;

/** Hard backend cap on `limit`; exceeded values are clamped before the request is built. */
export const MAX_SERVER_LIMIT = 200;

/**
 * Normalizes a requested page size into the server-accepted range `[1, 200]`.
 * Non-finite or below-one input (including `NaN`, `Infinity` and `-0` coerced
 * from missing values) falls back to {@link DEFAULT_PAGE_SIZE} so a malformed
 * `limit` never reaches the query string; a finite value above the cap is
 * clamped and warned about to aid log triage. Logs the numeric limit only —
 * never a cursor or a financial value.
 */
export function clampLimit(limit: number): number {
  if (!Number.isFinite(limit) || limit < 1) {
    return DEFAULT_PAGE_SIZE;
  }

  const floored = Math.floor(limit);
  if (floored > MAX_SERVER_LIMIT) {
    console.warn('[pagination] limit above server cap, clamping to', MAX_SERVER_LIMIT);
    return MAX_SERVER_LIMIT;
  }

  return floored;
}

/**
 * Serializes cursor-pagination parameters for a list endpoint, e.g.
 * `'?limit=50&cursor=eyJvZmZzZXQiOjIwMH0%3D'`. Always prefixed with `'?'`;
 * the cursor is omitted when nullish or empty. `URLSearchParams` is the sole
 * serializer so a crafted cursor cannot split into extra parameters, and its
 * value is passed through without decoding.
 */
export function buildCursorQuery(cursor: string | null | undefined, limit: number): string {
  const params = new URLSearchParams({ limit: String(clampLimit(limit)) });
  if (cursor) {
    params.set('cursor', cursor);
  }
  return `?${params.toString()}`;
}

/**
 * Appends one page's items to an accumulator for infinite-query folding.
 * Returns a new array — never mutates `acc`, which React re-render detection
 * and stale-filter protection both depend on.
 */
export function mergePages<T>(acc: T[], page: Page<T>): T[] {
  return [...acc, ...(page.items ?? [])];
}

/** Shape returned by {@link useCursorStack}. */
export interface CursorStack {
  /** Records the cursor that reproduces the next page; call it only on a successful fetch. */
  push: (nextCursor: string) => void;
  /** Restores the prior cursor. No-op on an empty stack, leaving `current === null`. */
  back: () => void;
  /** Cursor to fetch with; `null` means the first page. */
  current: string | null;
}

/**
 * Bounded navigation history over forward-only server cursors, giving
 * "Previous" semantics without client-side slicing. `current` is derived from
 * the stack top, so it can never drift out of sync with the history.
 *
 * Consumer contracts: changing page size MUST reset the stack to empty, since
 * a mid-stream cursor is meaningless under a new limit; and a failed fetch must
 * neither push nor pop, so Retry re-issues the same cursor from the same page.
 * Pure state — no effects, no fetching.
 */
export function useCursorStack(): CursorStack {
  const [stack, setStack] = useState<string[]>([]);

  const push = useCallback((nextCursor: string) => {
    setStack((prev) => [...prev, nextCursor]);
  }, []);

  const back = useCallback(() => {
    setStack((prev) => (prev.length === 0 ? prev : prev.slice(0, -1)));
  }, []);

  const current = stack.length === 0 ? null : stack[stack.length - 1];

  return { push, back, current };
}
