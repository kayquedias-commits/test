// Audit-log query hooks: debounced infinite query over the append-only trail plus
// the sealed-export mutation. Both verbs are read-only against the log itself —
// the export mutation only asks the server to package what the query already
// shows, mirroring the backend's never-update/never-delete contract.
//
// The draft/applied filter split is the core interaction contract: keystrokes
// mutate draft state only; a request fires when the 150ms debounce commits the
// draft into the applied filter set, which is the sole contents of the query key
// (draft state must never appear there, or every character would re-fire a query).
//
// SECURITY: entries arriving from the trail are untrusted text — render them with
// framework escaping only ({entry.actor_name}), never dangerouslySetInnerHTML or
// innerHTML. Cursors are opaque server tokens: passed back verbatim, never
// decoded, parsed or logged. Nothing here touches localStorage/sessionStorage;
// draft state lives in React state only, since audit records are SOX/GDPR-
// relevant and must not gain unauthorized client-side copies.

import { useCallback, useEffect, useRef, useState } from 'react';
import { useInfiniteQuery, useMutation, type InfiniteData } from '@tanstack/react-query';

import {
  exportAuditTrail,
  queryAuditLogs,
  type AuditLogEntry,
  type AuditLogFilters,
} from '@/api/auditLogs';
import type { Page } from '@/types/api';
import { computeBackoff } from '@/utils/backoff';
import { describeError, type ErrorCopy } from '@/utils/errorCopy';
import { DEFAULT_PAGE_SIZE, clampLimit, mergePages } from '@/utils/pagination';

/** Keystroke-to-commit interval; ≥150ms keeps typing fluid (Doherty) while absorbing sub-threshold bursts. */
const AUDIT_DEBOUNCE_MS = 150;

// Append-only log: previously-seen pages never mutate, only the tail grows, so a
// 30s stale window is safe and spares compliance users refetch flashes on remount.
const AUDIT_STALE_TIME_MS = 30_000;

const RETRY_AFTER_CAP_MS = 30_000;

// Not in the ErrorCode taxonomy (that file is a closed compile-time gate edited
// centrally), so its targeted copy lives here until the taxonomy gains the code.
const EXPORT_WINDOW_TOO_LARGE_CODE = 'EXPORT_WINDOW_TOO_LARGE';

// Static HTML-safe strings — render via JSX text children / textContent only.
const EXPORT_WINDOW_TOO_LARGE_COPY: ErrorCopy = {
  title: 'The export window is too large',
  detail:
    'The export window contains too many records. Narrow the date range to 12 months or fewer to generate the sealed trail.',
  nextSteps: [
    'Shorten the date range to 12 months or fewer.',
    'Optionally filter by action type to reduce the record count.',
  ],
  retryable: false,
};

const SAFE_FILENAME_CHARS = /[^a-zA-Z0-9._-]+/g;
const MAX_FILENAME_LENGTH = 200;
const FALLBACK_FILENAME = 'audit-trail';

/** Structural shape of ApiError in api/client.ts, duck-typed so this module does not import the transport layer. */
interface AuditApiErrorLike {
  status?: number;
  errorCode?: string | null;
  retryAfter?: number | null;
}

/** Structural mirror of DownloadResult (api/client.ts); only the fields the download helper needs. */
interface DownloadResultLike {
  blob: Blob;
  filename?: string;
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === 'AbortError';
}

function errorCodeOf(err: unknown): string | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const { errorCode } = err as AuditApiErrorLike;
  return typeof errorCode === 'string' ? errorCode : undefined;
}

function retryAfterMsOf(err: unknown): number {
  if (typeof err !== 'object' || err === null) return 0;
  const { retryAfter } = err as AuditApiErrorLike;
  // Untrusted header-derived value: only a finite positive number is honored, clamped to the policy cap.
  if (typeof retryAfter === 'number' && Number.isFinite(retryAfter) && retryAfter > 0) {
    return Math.min(retryAfter * 1000, RETRY_AFTER_CAP_MS);
  }
  return 0;
}

// 401/403/422 are results to render, never to hammer: a cursor continuation must
// not be re-issued with a stale token, and validation failures will not heal on retry.
function isRetryableQueryError(err: unknown): boolean {
  if (isAbortError(err)) return false;
  if (typeof err !== 'object' || err === null) return true; // fetch network rejection
  const { status } = err as AuditApiErrorLike;
  if (status === undefined) return true;
  if (status === 408 || status === 429) return true;
  if (status >= 400 && status < 500) return false;
  return status >= 500;
}

/**
 * Selects user-facing copy for an export/query failure. The window-too-large
 * result gets targeted, solution-oriented copy; everything else routes through
 * the shared errorCopy taxonomy. Never reads server title/detail text.
 */
function toErrorCopy(err: unknown): ErrorCopy {
  if (errorCodeOf(err) === EXPORT_WINDOW_TOO_LARGE_CODE) {
    return EXPORT_WINDOW_TOO_LARGE_COPY;
  }
  return describeError(err);
}

/** Strips everything outside [a-zA-Z0-9._-] (runs collapse to `_`), caps at 200 chars; guards against path traversal and null bytes in `download`. */
function sanitizeDownloadFilename(name: string | undefined): string {
  if (name === undefined) return FALLBACK_FILENAME;
  const cleaned = name.replace(SAFE_FILENAME_CHARS, '_').slice(0, MAX_FILENAME_LENGTH);
  // "." / ".." / "___" carry no usable identity — a name with no alphanumeric content falls back.
  return cleaned.replace(/[._-]/g, '').length > 0 ? cleaned : FALLBACK_FILENAME;
}

/**
 * Triggers a browser download from the sealed-bundle blob. The blob is passed
 * through untouched — re-encoding would break the hash-chain integrity the
 * export is attested on. Blob URL is revoked on the next tick so the download
 * is never cut short, and the anchor never outlives this call.
 */
function triggerBlobDownload(result: DownloadResultLike): void {
  const url = URL.createObjectURL(result.blob);
  const anchor = document.createElement('a');
  try {
    anchor.href = url;
    anchor.download = sanitizeDownloadFilename(result.filename);
    anchor.rel = 'noopener';
    document.body.appendChild(anchor);
    anchor.click();
  } finally {
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }
}

/**
 * Copies only the six declared filter keys, in fixed order, keeping defined
 * values — the deterministic serialization the query key depends on, so an
 * equivalent filter set can never churn the key (or cache) non-deterministically.
 * The closed key set also means prototype-polluted or unexpected keys never
 * enter the query key.
 */
function normalizeFilters(filters: AuditLogFilters): AppliedAuditFilters {
  const normalized: AuditLogFilters = {};
  if (filters.userId !== undefined) normalized.userId = filters.userId;
  if (filters.from !== undefined) normalized.from = filters.from;
  if (filters.to !== undefined) normalized.to = filters.to;
  if (filters.action !== undefined) normalized.action = filters.action;
  if (filters.resourceType !== undefined) normalized.resourceType = filters.resourceType;
  if (filters.resourceId !== undefined) normalized.resourceId = filters.resourceId;
  return normalized;
}

/**
 * The committed (debounced) filter set carried by the query key: a plain
 * `AuditLogFilters` with only set keys present, in normalized key order.
 */
export type AppliedAuditFilters = AuditLogFilters;

/** State and transitions returned by {@link useAuditQueryDraft}. */
export interface AuditQueryDraft {
  /** Current input values, including uncommitted keystrokes. Feed the form inputs from this. */
  draft: AuditLogFilters;
  /** Committed filter set; `null` until the first commit — the consumer renders the "select a date range" prompt while null. */
  committed: AppliedAuditFilters | null;
  /** True between the last keystroke and the debounced commit; drives the "search pending" affordance. */
  isPendingCommit: boolean;
  /** Shallow-merges a patch into the draft and (re)schedules the debounced commit. Unknown keys are ignored. */
  setDraft: (patch: Partial<AuditLogFilters>) => void;
  /** Commits the current draft immediately ("Apply now" / Enter), cancelling the pending debounce. */
  commit: () => void;
  /** Cancels the pending debounce without discarding the draft text (reset/clear button). */
  cancel: () => void;
  /** Empties the draft and un-commits (committed → null), returning the view to its initial prompt. The query-key change does the cache invalidation. */
  clear: () => void;
}

/**
 * Debounced draft/applied filter state for the audit-log query builder.
 *
 * Keystrokes only ever touch `draft`; after `debounceMs` of quiet the draft is
 * normalized into `committed`, which is what the query key serializes — so a
 * superseded keystroke can never fire a request. `null` committed means "no
 * query yet". All state is React-local: audit parameters must not be persisted
 * to browser storage.
 */
export function useAuditQueryDraft(
  initial: AuditLogFilters = {},
  debounceMs: number = AUDIT_DEBOUNCE_MS,
): AuditQueryDraft {
  const [draft, setDraftState] = useState<AuditLogFilters>(() => normalizeFilters(initial));
  const [committed, setCommitted] = useState<AppliedAuditFilters | null>(null);
  const [isPendingCommit, setIsPendingCommit] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  // The debounce closure must observe the latest draft at fire time, not the
  // draft as it stood when the timer was scheduled.
  const draftRef = useRef(draft);
  draftRef.current = draft;

  const clearTimer = useCallback(() => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const commitNow = useCallback(() => {
    clearTimer();
    setCommitted(normalizeFilters(draftRef.current));
    setIsPendingCommit(false);
  }, [clearTimer]);

  const setDraft = useCallback(
    (patch: Partial<AuditLogFilters>) => {
      setDraftState((prev) => normalizeFilters({ ...prev, ...patch }));
      setIsPendingCommit(true);
      clearTimer();
      timerRef.current = setTimeout(commitNow, debounceMs);
    },
    [clearTimer, commitNow, debounceMs],
  );

  const cancel = useCallback(() => {
    clearTimer();
    setIsPendingCommit(false);
  }, [clearTimer]);

  const clear = useCallback(() => {
    clearTimer();
    setDraftState({});
    setCommitted(null);
    setIsPendingCommit(false);
  }, [clearTimer]);

  useEffect(() => clearTimer, [clearTimer]);

  return { draft, committed, isPendingCommit, setDraft, commit: commitNow, cancel, clear };
}

/** Options for {@link useAuditLogQuery}. */
export interface AuditLogQueryOptions {
  /** Additional gate beyond `applied !== null` (e.g. tab activation). */
  enabled?: boolean;
  /** Requested page size; clamped to [1, 200]. Mobile surfaces pass 25 via PAGE_SIZE_OPTIONS. */
  limit?: number;
}

/**
 * Cursor-paged infinite query over the immutable audit trail.
 *
 * Pass the `committed` set from {@link useAuditQueryDraft}: the key
 * `['audit-logs', applied, limit]` contains only applied filters, so draft
 * keystrokes never re-trigger fetching, and background refetch (`isFetching`)
 * stays distinguishable from first-page load (`isLoading`) for the skeleton vs.
 * progress-bar treatments. `next_cursor` flows through `pageParam` verbatim —
 * never decoded or reconstructed. `retryAfter` from a 429/503 wins over the
 * exponential backoff within the 30s policy cap; 4xx results are surfaced
 * untouched for the consumer to render, with 401s already routed to the
 * session handler by the transport layer.
 */
export function useAuditLogQuery(
  applied: AppliedAuditFilters | null,
  options: AuditLogQueryOptions = {},
) {
  const limit = clampLimit(options.limit ?? DEFAULT_PAGE_SIZE);
  return useInfiniteQuery({
    queryKey: ['audit-logs', applied ?? {}, limit],
    queryFn: ({ pageParam, signal }) =>
      queryAuditLogs(applied ?? {}, pageParam, limit, { signal: signal ?? undefined }),
    initialPageParam: null as string | null,
    getNextPageParam: (lastPage: Page<AuditLogEntry>) =>
      lastPage.has_more && lastPage.next_cursor ? lastPage.next_cursor : undefined,
    enabled: (options.enabled ?? true) && applied !== null,
    staleTime: AUDIT_STALE_TIME_MS,
    // Compliance users reviewing results must not see them silently change on tab switch.
    refetchOnWindowFocus: false,
    retry: (failureCount, error) => failureCount < 2 && isRetryableQueryError(error),
    retryDelay: (attempt, error) => Math.max(retryAfterMsOf(error), computeBackoff(attempt)),
  });
}

/** Arguments for {@link useExportTrail}'s `mutate` / `mutateAsync`. */
export interface ExportTrailRequest {
  /** Same filter set as the applied query; the sealed bundle covers exactly this window. */
  filters: AuditLogFilters;
  /** Caller-owned cancellation (the Export dialog's Cancel button). */
  signal?: AbortSignal;
}

/** Return shape of {@link useExportTrail}. */
export interface UseExportTrailResult {
  mutate: (request: ExportTrailRequest) => void;
  mutateAsync: (request: ExportTrailRequest) => Promise<DownloadResultLike>;
  reset: () => void;
  status: 'idle' | 'pending' | 'success' | 'error';
  isPending: boolean;
  isSuccess: boolean;
  isError: boolean;
  data: DownloadResultLike | undefined;
  error: unknown;
  /** Static HTML-safe copy for the current failure, or null; render as text (role="alert" block, never innerHTML). */
  errorCopy: ErrorCopy | null;
  /** True when the failure was a caller-initiated cancel — render "Export cancelled", not "Export failed". */
  isCancelled: boolean;
}

/**
 * Requests a cryptographically sealed audit-trail bundle for a filter window.
 *
 * The only write-capable call against the audit module, and it mutates no log
 * rows — the server packages a read. On success the blob download is triggered
 * immediately; the bytes are never inspected or re-encoded, preserving the
 * hash-chain attestation. Deliberately unretried: every attempt mints a new
 * sealed bundle and its own export audit entry, so failures surface for an
 * explicit user re-trigger (`reset()` then `mutate()` again, after narrowing
 * the window if `errorCopy` says the range is too large). The transport carries
 * the Bearer token; no ambient credentials are added here.
 */
export function useExportTrail(): UseExportTrailResult {
  const mutation = useMutation({
    mutationKey: ['audit-logs', 'export'],
    mutationFn: ({ filters, signal }: ExportTrailRequest) =>
      exportAuditTrail(filters, signal ? { signal } : {}),
    onSuccess: (result) => {
      triggerBlobDownload(result);
    },
  });

  return {
    mutate: mutation.mutate,
    mutateAsync: mutation.mutateAsync,
    reset: mutation.reset,
    status: mutation.status,
    isPending: mutation.isPending,
    isSuccess: mutation.isSuccess,
    isError: mutation.isError,
    data: mutation.data,
    error: mutation.error,
    errorCopy: mutation.error ? toErrorCopy(mutation.error) : null,
    isCancelled: isAbortError(mutation.error),
  };
}

/**
 * Folds loaded pages into one display list in fetch order (server order:
 * timestamp descending, deterministic id tie-break) — no client sorting, so
 * the rendered order stays evidentiarily deterministic. Rows are untrusted
 * text: render with framework escaping only.
 */
export function auditEntriesFrom(
  data: InfiniteData<Page<AuditLogEntry>, string | null> | undefined,
): AuditLogEntry[] {
  if (data === undefined) return [];
  return data.pages.reduce<AuditLogEntry[]>((acc, page) => mergePages(acc, page), []);
}
