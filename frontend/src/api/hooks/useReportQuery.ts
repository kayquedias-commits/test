/**
 * Read-side query hooks for the report domain (Module F data supply): the full
 * artifact with first-page rows (`useReport`), incremental cursor pages
 * (`useReportSectionPage`), and history/dashboard listings
 * (`useReportSummaries`).
 *
 * These hooks are the sole writer into the normalized report cache
 * (`@/app/store` -> reportSlice). The slice's invariants — server row order,
 * decimal-string cells, version integrity, dedup-by-id page stitching — are
 * preserved by passing response fields through untouched: no client-side
 * financial computation, sorting, filtering, rounding or null-coercion occurs
 * here, and `TypedCell.value` is never parsed into a float.
 *
 * Freshness is a compliance control, not decoration: every result carries
 * `isStale`/`freshness` derived from the metadata `api/client` captures from
 * the response, read fail-closed — anything short of an explicit fresh signal
 * surfaces as stale (§7: cached financial data is never shown without a
 * freshness indicator).
 *
 * @security Read-only by construction: only the GET-mapped `api/reports`
 * functions are used, never a mutation verb. Report/section ids and cursors
 * are opaque server tokens validated against allowlist shapes before use and
 * passed back verbatim — never decoded, parsed, logged, or interpolated into
 * a hand-built URL (URL building is apiClient's job). Query keys carry opaque
 * ids and allowlisted filter fields only — never entity names, periods, or
 * financial values. Every string field on the returned payloads is UNTRUSTED
 * server text: consumers must render it via framework text binding only
 * (never `innerHTML`/`dangerouslySetInnerHTML` — the CWE-79 boundary lives in
 * the render layer, and sanitizing at ingestion would corrupt financial
 * content). Errors carry static copy plus a correlation id; response bodies
 * are never retained or logged (OWASP A05). The TanStack cache is in-memory
 * only: do NOT enable query-client persistence — financial data must not
 * survive a refresh without re-authentication, and logout/role-change paths
 * must clear the query client alongside the report cache.
 */

import { keepPreviousData, useQuery } from '@tanstack/react-query';

import { getReport, listReports } from '@/api/reports';
import type { ReportSummary } from '@/api/reports';
import { useReportStore } from '@/app/store';
import type { ApprovalState, ReportPage, ReportResponse } from '@/types/report';
import { DEFAULT_PAGE_SIZE, MAX_SERVER_LIMIT, clampLimit } from '@/utils/pagination';

/**
 * Approved/archived artifacts are immutable, so the client may reuse them for
 * the §7.1 1-hour HTTP-cache window. Draft/pending artifacts always refetch
 * (`staleTime: 0`): a role downgrade or re-generation must never be masked by
 * a pre-approval cache hit. gcTime mirrors that split.
 */
const APPROVED_STALE_TIME_MS = 3_600_000;
const APPROVED_GC_TIME_MS = 3_600_000;
const TRANSIENT_STALE_TIME_MS = 0;
const TRANSIENT_GC_TIME_MS = 300_000;

/** History listings and row slices are cheap and cursor-scoped; 30 s avoids remount storms. */
const LIST_STALE_TIME_MS = 30_000;

const MAX_RETRY_ATTEMPTS = 3;
const MAX_BACKOFF_MS = 30_000;

/** Same opaque-id allowlist shape api/reports enforces before interpolation. */
const OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * Base64url plus optional base64 padding, length-capped at 256. Deliberately
 * excludes `/`, `..`, `?`, `&`, `#`, whitespace and control bytes so a
 * tampered cursor is refused client-side instead of forwarded to the API.
 */
const OPAQUE_CURSOR_PATTERN = /^[A-Za-z0-9_=-]{1,256}$/;

/** Stand-in key segment when an id fails validation; no request is ever issued for it. */
const INVALID_ID_KEY = '__invalid__';

/** Deterministic query-key surface — one owner, stable across every consumer (Nielsen #4). */
export const reportKeys = {
  detail: (reportId: string) => ['report', reportId] as const,
  sectionPage: (reportId: string, sectionId: string, cursor: string | null) =>
    ['report', reportId, 'section', sectionId, cursor ?? 'initial'] as const,
  summaries: (filters: NormalizedSummaryFilters) => ['reports', filters] as const,
};

export type ReportQueryErrorCode =
  | 'NETWORK'
  | 'SESSION_EXPIRED'
  | 'FORBIDDEN'
  | 'NOT_FOUND'
  | 'RATE_LIMITED'
  | 'SERVER'
  | 'CLIENT'
  | 'UNKNOWN';

const ERROR_COPY: Record<ReportQueryErrorCode, { title: string; nextSteps: string[] }> = {
  NETWORK: {
    title: 'Network unavailable',
    nextSteps: ['Check your connection and try again.', 'Rows already loaded stay on screen.'],
  },
  SESSION_EXPIRED: {
    title: 'Your session has expired',
    nextSteps: ['Sign in again to continue.', 'You return to this report after signing in.'],
  },
  FORBIDDEN: {
    title: 'You do not have access to this report',
    nextSteps: ['If you believe this is a mistake, contact your administrator.'],
  },
  NOT_FOUND: {
    title: 'This report is no longer available',
    nextSteps: ['Return to report history and choose another report.'],
  },
  RATE_LIMITED: {
    title: 'System processing peak load',
    nextSteps: ['Wait for the countdown, then try again.', 'Repeated attempts extend the wait.'],
  },
  SERVER: {
    title: 'Report service is temporarily unavailable',
    nextSteps: ['Try again in a moment.', 'Rows already loaded stay on screen.'],
  },
  CLIENT: {
    title: 'The report request could not be started',
    nextSteps: ['Reload the page.', 'If this keeps happening, contact IT Support with the reference code.'],
  },
  UNKNOWN: {
    title: 'Something went wrong while loading the report',
    nextSteps: ['Try again in a moment.', 'If this keeps happening, contact IT Support with the reference code.'],
  },
};

/** Transport codes that mean "degraded backend" and warrant the retry-prompt UI. */
const DEGRADED_ERROR_CODES = new Set(['SOURCE_UNAVAILABLE', 'PARTIAL_DATA_INCOMPLETE']);

/**
 * Normalized query failure. Carries a static, HTML-safe copy table plus the
 * correlation id only — never the backend response body, which may contain
 * internal identifiers or other users' data (OWASP A05).
 */
export class ReportQueryError extends Error {
  readonly code: ReportQueryErrorCode;
  readonly title: string;
  readonly nextSteps: string[];
  readonly status?: number;
  readonly retryable: boolean;
  readonly isDegraded: boolean;
  readonly retryAfterSeconds?: number;
  readonly correlationId?: string;

  constructor(init: {
    code: ReportQueryErrorCode;
    status?: number;
    retryable: boolean;
    isDegraded?: boolean;
    retryAfterSeconds?: number;
    correlationId?: string;
  }) {
    super(ERROR_COPY[init.code].title);
    this.name = 'ReportQueryError';
    this.code = init.code;
    this.title = ERROR_COPY[init.code].title;
    this.nextSteps = ERROR_COPY[init.code].nextSteps;
    this.status = init.status;
    this.retryable = init.retryable;
    this.isDegraded = init.isDegraded === true || init.code === 'SERVER';
    this.retryAfterSeconds = init.retryAfterSeconds;
    this.correlationId = init.correlationId;
  }
}

interface ApiErrorLike {
  status?: unknown;
  errorCode?: unknown;
  retryAfter?: unknown;
  correlationId?: unknown;
  correlation_id?: unknown;
  name?: unknown;
}

function isAbortError(error: unknown): boolean {
  return (error as ApiErrorLike | null)?.name === 'AbortError';
}

function statusOf(error: unknown): number | undefined {
  const raw = (error as ApiErrorLike | null)?.status;
  return typeof raw === 'number' && Number.isFinite(raw) ? raw : undefined;
}

function retryAfterSecondsOf(error: unknown): number | undefined {
  const raw = (error as ApiErrorLike | null)?.retryAfter;
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw < 0) return undefined;
  return Math.min(Math.ceil(raw), Math.floor(MAX_BACKOFF_MS / 1000));
}

function correlationIdOf(error: unknown): string | undefined {
  const e = error as ApiErrorLike | null;
  const raw = e?.correlationId ?? e?.correlation_id;
  return typeof raw === 'string' && raw !== '' ? raw : undefined;
}

function codeForStatus(status: number | undefined): ReportQueryErrorCode {
  switch (status) {
    case 401:
      return 'SESSION_EXPIRED';
    case 403:
      return 'FORBIDDEN';
    case 404:
      return 'NOT_FOUND';
    case 408:
    case 429:
      return 'RATE_LIMITED';
    default:
      return status === undefined ? 'NETWORK' : status >= 500 ? 'SERVER' : 'UNKNOWN';
  }
}

function isRetryableStatus(status: number | undefined): boolean {
  // A transport rejection is a transient condition, not a server verdict.
  if (status === undefined) return true;
  if (status === 408 || status === 429) return true;
  // 401/403 must never retry: re-issuing with a lapsed or down-scoped token is
  // a no-op loop, and a cached page may not be served under reduced privileges.
  if (status < 500) return false;
  return true;
}

function isRetryableQueryError(error: unknown): boolean {
  if (isAbortError(error)) return false;
  if (error instanceof ReportQueryError) return error.retryable;
  return isRetryableStatus(statusOf(error));
}

/** Exponential backoff capped at 30 s; a server Retry-After always wins. */
function queryRetryDelay(attempt: number, error: unknown): number {
  const exponential = Math.min(1000 * 2 ** attempt, MAX_BACKOFF_MS);
  const serverWait = (retryAfterSecondsOf(error) ?? 0) * 1000;
  return Math.min(Math.max(exponential, serverWait), MAX_BACKOFF_MS);
}

const READ_RETRY_DEFAULTS = {
  retry: (failureCount: number, error: Error) =>
    isRetryableQueryError(error) && failureCount < MAX_RETRY_ATTEMPTS,
  retryDelay: queryRetryDelay,
  refetchOnWindowFocus: false,
};

function isValidOpaqueId(value: unknown): value is string {
  return typeof value === 'string' && OPAQUE_ID_PATTERN.test(value);
}

function isValidCursor(value: unknown): value is string {
  return typeof value === 'string' && OPAQUE_CURSOR_PATTERN.test(value);
}

/** getReport without `page` returns the full-artifact arm of the union. */
function isFullReport(value: ReportResponse | ReportPage): value is ReportResponse {
  return (value as ReportResponse | null)?.report_metadata != null;
}

/** getReport with `page` returns the cursor-slice arm of the union. */
function isRowPage(value: ReportResponse | ReportPage): value is ReportPage {
  return Array.isArray((value as ReportPage | null)?.items);
}

type Freshness = { isStale: boolean; freshness: 'fresh' | 'stale' | 'unknown' };

/**
 * Fail-closed freshness read. Absent or unrecognized metadata yields
 * `isStale: true` — presenting unverified data as fresh is exactly the §7
 * violation this control prevents, so the conservative direction is the safe
 * one even for approved artifacts.
 */
function freshnessFromMeta(meta: unknown): Freshness {
  const m = meta as { isStale?: unknown; freshness?: unknown } | null | undefined;
  if (m) {
    if (m.freshness === 'fresh') return { isStale: false, freshness: 'fresh' };
    if (m.freshness === 'stale') return { isStale: true, freshness: 'stale' };
    if (m.isStale === true) return { isStale: true, freshness: 'stale' };
    if (m.isStale === false) return { isStale: false, freshness: 'fresh' };
  }
  return { isStale: true, freshness: 'unknown' };
}

/**
 * Server page-size contract check. An oversized slice is surfaced with numeric
 * counts only — never truncated, never logging row or entity content — so IT
 * Support triage can detect the misconfiguration.
 */
function warnIfOversizedPage(items: readonly unknown[], context: string): void {
  if (items.length > MAX_SERVER_LIMIT) {
    console.warn(
      `[useReportQuery] ${context}: server returned ${items.length} rows, above the ${MAX_SERVER_LIMIT} cap`,
    );
  }
}

/**
 * Mirrors a full artifact into the normalized cache. `upsertReport` stores
 * sections with rows stripped, so each section's inline first page is written
 * with `upsertPage(..., null, { replace: true })` — a null cursor is the
 * slice's replace signal, keeping first-page semantics and dedup in one path.
 */
function mirrorFullReport(report: ReportResponse): void {
  const store = useReportStore.getState();
  store.upsertReport(report);
  for (const section of report.data_sections) {
    store.upsertPage(section.id, section.rows, null, {
      replace: true,
      hasMore: section.has_more,
    });
  }
}

export interface UseReportOptions {
  /** Extra disable switch, combined with the validity guard. */
  enabled?: boolean;
  /**
   * Lifecycle hint from a history-row summary so the query can adopt the
   * §7.1 approved-artifact caching tier on first paint. Omit for unknown or
   * mutable states — the default (always refetch) is the safe side.
   */
  lifecycle?: ApprovalState;
}

export interface ReportDetailResult extends Freshness {
  report: ReportResponse;
}

/**
 * useReport(reportId) — GET /reports/{id}: metadata plus first section pages,
 * mirrored into reportSlice (reportsById/sectionsById/rowsById) on success.
 * TanStack idioms (data/error/isPending/isFetching/refetch) pass through
 * unrenamed; the additions let consumers render skeleton (isPending && !data),
 * background refetch, staleness badge, degraded retry banner and empty state
 * from distinct flags — never a collapsed `loading` boolean.
 *
 * In-flight requests cannot be aborted at the API layer (getReport takes no
 * signal); TanStack drops results for unsubscribed keys, so a late response
 * after navigation never reaches the store.
 */
export function useReport(reportId: string | undefined, options: UseReportOptions = {}) {
  const validId = isValidOpaqueId(reportId);
  if (reportId !== undefined && !validId) {
    // Client-side rejection: the invalid value never enters a URL. The log line
    // carries no value echo (CWE-79).
    console.warn('[useReportQuery] rejected non-opaque report id');
  }

  const approvedLike = options.lifecycle === 'approved' || options.lifecycle === 'archived';
  const query = useQuery({
    queryKey: reportKeys.detail(validId ? (reportId as string) : INVALID_ID_KEY),
    queryFn: async (): Promise<ReportDetailResult> => {
      const id = reportId as string;
      useReportStore.getState().markLoading(id);
      try {
        const result = await getReport(id);
        const freshness = freshnessFromMeta(result.meta);
        if (!isFullReport(result.data)) {
          console.warn('[useReportQuery] full-artifact response missing report_metadata');
          throw new ReportQueryError({ code: 'UNKNOWN', retryable: false });
        }
        for (const section of result.data.data_sections) {
          warnIfOversizedPage(section.rows, 'report section');
        }
        mirrorFullReport(result.data);
        return { report: result.data, ...freshness };
      } catch (error) {
        if (!isAbortError(error)) useReportStore.getState().markError(id);
        throw asQueryError(error);
      }
    },
    enabled: (options.enabled ?? true) && validId,
    staleTime: approvedLike ? APPROVED_STALE_TIME_MS : TRANSIENT_STALE_TIME_MS,
    gcTime: approvedLike ? APPROVED_GC_TIME_MS : TRANSIENT_GC_TIME_MS,
    ...READ_RETRY_DEFAULTS,
  });

  return withReportSurface(query, validId, (data) => {
    const sections = data.report.data_sections;
    return sections.every((s) => s.rows.length === 0 && !s.has_more);
  });
}

export interface UseReportSectionPageOptions {
  enabled?: boolean;
  /** Requested page size; normalized via clampLimit, never accepted above 200. */
  limit?: number;
}

export interface ReportSectionPageResult extends Freshness {
  page: ReportPage;
}

/**
 * useReportSectionPage(reportId, sectionId, cursor?) — one incremental cursor
 * slice appended to the rows already in the normalized store. The store's
 * dedup-by-`sectionId:rowId` guarantees cursor stitching without duplicates;
 * an in-flight page never clears rendered rows, so no placeholder data is
 * needed and a failed page leaves prior rows visible with the error for a
 * non-blocking retry banner (Nielsen #3).
 *
 * `cursor` must be a server-issued opaque token; a malformed value aborts the
 * request client-side and surfaces a CLIENT error rather than forwarding a
 * tampered token. `isFetchingNextPage` is the "next page loading" signal —
 * consumers pair it with `aria-busy` on the load-more control and must debounce
 * auto-advance at ≥ 150 ms so a render loop cannot defeat dedup and burn the
 * rate-limit budget.
 */
export function useReportSectionPage(
  reportId: string | undefined,
  sectionId: string | undefined,
  cursor: string | null = null,
  options: UseReportSectionPageOptions = {},
) {
  const validIds = isValidOpaqueId(reportId) && isValidOpaqueId(sectionId);
  const validCursor = cursor === null || isValidCursor(cursor);
  if (cursor !== null && !validCursor) {
    console.warn('[useReportQuery] rejected malformed pagination cursor');
  }
  const keyValid = validIds && validCursor;

  const query = useQuery({
    queryKey: reportKeys.sectionPage(
      keyValid ? (reportId as string) : INVALID_ID_KEY,
      keyValid ? (sectionId as string) : INVALID_ID_KEY,
      keyValid ? cursor : null,
    ),
    queryFn: async (): Promise<ReportSectionPageResult> => {
      const id = reportId as string;
      const sec = sectionId as string;
      useReportStore.getState().markLoading(id);
      try {
        const result = await getReport(id, {
          sectionId: sec,
          cursor,
          limit: clampLimit(options.limit ?? DEFAULT_PAGE_SIZE),
        });
        const freshness = freshnessFromMeta(result.meta);
        if (!isRowPage(result.data)) {
          console.warn('[useReportQuery] paged response missing items array');
          throw new ReportQueryError({ code: 'UNKNOWN', retryable: false });
        }
        warnIfOversizedPage(result.data.items, 'section page');
        // Append semantics (cursor non-null) with dedup owned by reportSlice.
        useReportStore
          .getState()
          .upsertPage(sec, result.data.items, cursor, { hasMore: result.data.has_more });
        return { page: result.data, ...freshness };
      } catch (error) {
        if (!isAbortError(error)) useReportStore.getState().markError(id);
        throw asQueryError(error);
      }
    },
    enabled: (options.enabled ?? true) && keyValid,
    staleTime: LIST_STALE_TIME_MS,
    ...READ_RETRY_DEFAULTS,
  });

  const surface = withReportSurface(query, keyValid, (data) => !data.page.has_more && data.page.items.length === 0);
  const page = surface.data?.page;
  return {
    ...surface,
    hasNextPage: page?.has_more ?? false,
    nextCursor: page?.next_cursor ?? null,
    isLastPage: page !== undefined && !page.has_more,
    isFetchingNextPage: query.isFetching && surface.data !== undefined,
    // Monotonic counter so the table region can announce "additional rows
    // loaded" via aria-live (WCAG dynamic-content feedback).
    dataVersion: query.dataUpdateCount,
  };
}

/** History/dashboard listing filters — the allowlisted surface forwarded to GET /reports. */
export interface ReportSummaryFilters {
  entityId?: string;
  /** ISO date (YYYY-MM-DD), caller-normalized to UTC; fiscal math is backend authority. */
  from?: string;
  to?: string;
  type?: string;
}

interface NormalizedSummaryFilters {
  entityId?: string;
  from?: string;
  to?: string;
  type?: string;
  cursor?: string;
}

export interface UseReportSummariesOptions {
  enabled?: boolean;
  /** Opaque cursor from the prior page; the current page's `nextCursor`. */
  cursor?: string | null;
  limit?: number;
}

export interface ReportSummariesResult extends Freshness {
  page: { items: ReportSummary[]; next_cursor: string | null; has_more: boolean };
}

/**
 * Copies only the declared filter keys (plus cursor) in fixed order, dropping
 * undefined values. Unknown or prototype-polluted keys never reach the query
 * key or the wire, and the key stays deterministic across renders.
 */
function normalizeSummaryFilters(
  filters: ReportSummaryFilters,
  cursor: string | null | undefined,
): NormalizedSummaryFilters {
  const normalized: NormalizedSummaryFilters = {};
  if (filters.entityId !== undefined) normalized.entityId = filters.entityId;
  if (filters.from !== undefined) normalized.from = filters.from;
  if (filters.to !== undefined) normalized.to = filters.to;
  if (filters.type !== undefined) normalized.type = filters.type;
  if (cursor) normalized.cursor = cursor;
  return normalized;
}

/**
 * useReportSummaries(filters) — GET /reports history/dashboard listing: one
 * server-filtered page of ≤ 200 rows per call (the list UI never receives an
 * unbounded array to filter locally). Rows carry `lifecycle_state`,
 * `generated_at_utc` and `entity.name` unmodified — no client-side sorting,
 * filtering or post-processing. `keepPreviousData` keeps the table painted
 * during filter/cursor changes (no 0-rows flash); the replacing page carries
 * its own stale marker the moment it resolves. Listing rows are deliberately
 * not mirrored into reportSlice: they are transient UI summaries, not financial
 * artifacts, and keeping them out bounds what must be evicted on logout.
 */
export function useReportSummaries(
  filters: ReportSummaryFilters,
  options: UseReportSummariesOptions = {},
) {
  const cursor = options.cursor ?? null;
  const validCursor = cursor === null || isValidCursor(cursor);
  if (cursor !== null && !validCursor) {
    console.warn('[useReportQuery] rejected malformed pagination cursor');
  }
  const normalized = normalizeSummaryFilters(filters, validCursor ? cursor : undefined);

  const query = useQuery({
    queryKey: reportKeys.summaries(normalized),
    queryFn: async (): Promise<ReportSummariesResult> => {
      try {
        const result = await listReports({
          entityId: normalized.entityId,
          from: normalized.from,
          to: normalized.to,
          type: normalized.type,
          cursor: cursor ?? undefined,
          limit: clampLimit(options.limit ?? DEFAULT_PAGE_SIZE),
        });
        const freshness = freshnessFromMeta(result.meta);
        warnIfOversizedPage(result.data.items, 'summary listing');
        return { page: result.data, ...freshness };
      } catch (error) {
        throw asQueryError(error);
      }
    },
    enabled: (options.enabled ?? true) && validCursor,
    staleTime: LIST_STALE_TIME_MS,
    placeholderData: keepPreviousData,
    ...READ_RETRY_DEFAULTS,
  });

  const surface = withReportSurface(query, validCursor, (data) => data.page.items.length === 0 && !data.page.has_more);
  const page = surface.data?.page;
  return {
    ...surface,
    items: page?.items ?? [],
    hasNextPage: page?.has_more ?? false,
    nextCursor: page?.next_cursor ?? null,
    isLastPage: page !== undefined && !page.has_more,
    dataVersion: query.dataUpdateCount,
  };
}

/**
 * The subset of a TanStack Query result this file passes through. Declaring it
 * structurally keeps the surface explicit and version-tolerant; runtime spread
 * still forwards any additional observer fields.
 */
interface QueryLike<T> {
  data: T | undefined;
  error: unknown;
  isError: boolean;
  isLoading: boolean;
  isPending: boolean;
  isFetching: boolean;
  isPlaceholderData: boolean;
  isRefetching: boolean;
  dataUpdateCount: number;
  refetch: () => Promise<unknown>;
}

interface ReportQuerySurface<T> extends QueryLike<T> {
  isStale: boolean;
  freshness: 'fresh' | 'stale' | 'unknown';
  isEmpty: boolean;
  isDegraded: boolean;
  isRateLimited: boolean;
  retryAfterSeconds: number | undefined;
  isAuthExpired: boolean;
  isForbidden: boolean;
}

/**
 * Shared TanStack-idiom pass-through plus the derived security/UX surface:
 * distinct isPending/isFetching (skeleton vs. background refetch), fail-closed
 * isStale, degraded/rate-limited/auth-expired flags, and isEmpty (an empty
 * result set is a state, never an error). On session expiry or 403 the cached
 * payload is suppressed at this boundary — a page may not be served from a
 * lapsed or reduced authorization (least-privilege); the auth module owns the
 * redirect and the queryClient.clear().
 */
function withReportSurface<T extends Freshness>(
  query: QueryLike<T>,
  requestAllowed: boolean,
  isEmptyOf: (data: T) => boolean,
): ReportQuerySurface<T> {
  const error = query.error instanceof ReportQueryError ? query.error : null;
  const authBlocked = error?.code === 'SESSION_EXPIRED' || error?.code === 'FORBIDDEN';

  if (!requestAllowed) {
    return {
      data: undefined,
      error: new ReportQueryError({ code: 'CLIENT', retryable: false }),
      isError: true,
      isLoading: false,
      isPending: false,
      isFetching: false,
      isPlaceholderData: false,
      isRefetching: false,
      dataUpdateCount: 0,
      refetch: async () => undefined,
      isStale: false,
      freshness: 'unknown',
      isEmpty: false,
      isDegraded: false,
      isRateLimited: false,
      retryAfterSeconds: undefined,
      isAuthExpired: false,
      isForbidden: false,
    };
  }

  const data = authBlocked ? undefined : query.data;
  return {
    ...query,
    data,
    isStale: data?.isStale ?? false,
    freshness: data?.freshness ?? 'unknown',
    isEmpty: data !== undefined && isEmptyOf(data),
    isDegraded: error?.isDegraded ?? false,
    isRateLimited: error?.code === 'RATE_LIMITED',
    retryAfterSeconds: error?.retryAfterSeconds,
    isAuthExpired: error?.code === 'SESSION_EXPIRED',
    isForbidden: error?.code === 'FORBIDDEN',
  };
}
