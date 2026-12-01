// Read-only typed endpoints for the audit-trail module: query and sealed export.
// Transport, auth, CSRF, 429 queueing and error decoding live in apiClient; this
// module adds only the cheap pre-dispatch guards (date range, future window, action
// enum, limit clamp) so the query builder gets an inline error before a round-trip.
//
// Read-only by construction: this file exports exactly two functions and issues no
// PUT/PATCH/DELETE — and no POST — to `/audit-logs` other than `/audit-logs/export`.
// That absence is the SOX / segregation-of-duties control: no consuming page can wire
// an edit path into the immutable trail. Server-side scope enforcement is authoritative;
// no client-side role checks are performed here (they would be a bypassable, and
// therefore misleading, security boundary).
// No caching here: cursor paging is live-by-design for evidentiary queries.

import { apiClient, ApiError, type DownloadResult } from './client';
import type { ApiResult, Page } from '@/types/api';

/** Lifecycle and security event kinds an auditor can filter on. */
export type AuditAction =
  | 'generated'
  | 'approved'
  | 'rejected'
  | 'exported'
  | 'accessed'
  | 'permission_changed'
  | 'deleted';

/** One append-only audit-log record as returned by the trail query endpoint. */
export interface AuditLogEntry {
  /** Opaque identifier (UUIDv4/ULID) — never a sequential integer in URL construction. */
  id: string;
  event_type: string;
  /** PII-bearing identifier. Render only on Compliance/Audit/Admin role-gated surfaces. */
  actor_id: string;
  /** Opaque identifier (UUIDv4/ULID) — never a sequential integer in URL construction. */
  resource_id: string;
  /** Mirrors `AuditAction` on the wire, widened to `string` so an unrecognized server-side action renders as text instead of failing to type-check. */
  action: string;
  /** UTC instant; display layer keeps the UTC rendering — never silently converts to local time for the evidentiary view. */
  timestamp_utc: string;
  outcome: 'succeeded' | 'failed' | 'partial';
  /** Opaque token (UUIDv4/ULID). Never construct sequential URLs from this value. */
  correlation_id: string;
  /** Hash-chain verification flag. Forwarded verbatim to the renderer — never transformed, trimmed, case-folded or re-encoded at any layer. */
  integrity_marker: string;
}

/**
 * Filter set shared by the query and export verbs; every field is optional, and
 * an empty filter object is a valid full listing — but always paginated, never an
 * unbounded fetch.
 */
export interface AuditLogFilters {
  /** PII-bearing opaque UUID. It travels in the GET query string (proxy/browser-history visible), so it must never be an email or employee number. */
  userId?: string;
  /** Inclusive start date, `YYYY-MM-DD`, evaluated as UTC — not the viewer's local timezone. */
  from?: string;
  /** Inclusive end date, `YYYY-MM-DD`, UTC; must be ≥ `from` and within the configured future window. */
  to?: string;
  action?: AuditAction;
  resourceType?: string;
  resourceId?: string;
}

export interface AuditRequestOptions {
  /** Caller-owned cancellation. For export this is the `ExportTrailDialog` cancel button. */
  signal?: AbortSignal;
}

const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 200;
const FUTURE_WINDOW_DAYS = 30;

// Anchored single-pattern gate: also rejects timezone-offset characters, which
// must not reach server-side date parsers.
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;
const CONTROL_CHARS = /[\u0000-\u001F\u007F]/;

// Runtime membership gate for `action` — the TypeScript union is erased at compile
// time, so a form value arriving as an arbitrary string still has to be checked.
const AUDIT_ACTIONS: ReadonlySet<string> = new Set<string>([
  'generated',
  'approved',
  'rejected',
  'exported',
  'accessed',
  'permission_changed',
  'deleted',
]);

function validationError(detail: string): ApiError {
  return new ApiError({ status: 422, errorCode: 'VALIDATION_FAILED', detail });
}

function invalidDateRangeError(): ApiError {
  return new ApiError({
    status: 422,
    errorCode: 'INVALID_DATE_RANGE',
    detail: 'Start date must be on or before end date. Check the "From" field.',
  });
}

// Distinct from INVALID_DATE_RANGE so the query builder can target the "To" input
// specifically; errorCopy falls back to generic copy for codes it does not map,
// which the form replaces with this detail line.
function futureDateError(): ApiError {
  return new ApiError({
    status: 422,
    errorCode: 'DATE_FUTURE',
    detail: `End date cannot be more than ${FUTURE_WINDOW_DAYS} days ahead. Choose a date within the allowed range.`,
  });
}

/** Latest `to` date permitted, as a UTC `YYYY-MM-DD` string. */
function maxAllowedToDate(): string {
  return new Date(Date.now() + FUTURE_WINDOW_DAYS * 86_400_000).toISOString().slice(0, 10);
}

/**
 * Pre-dispatch guards shared by both verbs. Throws before the HTTP call so the
 * caller can render inline field errors. Server re-validates authoritatively.
 */
function validateFilters(filters: AuditLogFilters): void {
  const scalarValues: readonly (string | undefined)[] = [
    filters.userId,
    filters.from,
    filters.to,
    filters.resourceType,
    filters.resourceId,
  ];
  for (const value of scalarValues) {
    // Null bytes and other control characters break JSON parsers on some proxy
    // stacks and have no legitimate place in an identifier or date.
    if (value !== undefined && CONTROL_CHARS.test(value)) {
      throw validationError('Filter values cannot contain control characters.');
    }
  }

  for (const field of ['from', 'to'] as const) {
    const value = filters[field];
    if (value !== undefined && !ISO_DATE.test(value)) {
      const label = field === 'from' ? 'From' : 'To';
      throw validationError(`${label} date must be a calendar date in YYYY-MM-DD format (UTC).`);
    }
  }

  // Lexicographic comparison is correct for zero-padded ISO dates.
  if (filters.from !== undefined && filters.to !== undefined && filters.from > filters.to) {
    throw invalidDateRangeError();
  }
  if (filters.to !== undefined && filters.to > maxAllowedToDate()) {
    throw futureDateError();
  }
  if (filters.action !== undefined && !AUDIT_ACTIONS.has(filters.action)) {
    throw validationError('Unknown audit action filter. Choose one of the listed actions.');
  }
}

/**
 * Export body carrying only the filters actually set. Values pass through raw:
 * HTML-encoding them would double-encode opaque identifiers (escaping is the
 * rendering layer's job), and `JSON.stringify` in apiClient handles transport
 * escaping. Filters ride in the body rather than the query string so long filter
 * sets stay inside URL-length limits and predicates stay out of URLs and browser
 * history.
 */
function exportBodyFrom(filters: AuditLogFilters): Record<string, string> {
  const body: Record<string, string> = {};
  if (filters.userId !== undefined) body.userId = filters.userId;
  if (filters.from !== undefined) body.from = filters.from;
  if (filters.to !== undefined) body.to = filters.to;
  if (filters.action !== undefined) body.action = filters.action;
  if (filters.resourceType !== undefined) body.resourceType = filters.resourceType;
  if (filters.resourceId !== undefined) body.resourceId = filters.resourceId;
  return body;
}

/**
 * Query the immutable audit trail.
 *
 * Empty `filters` is a valid full listing; results are always paginated and `limit`
 * is clamped to 200 (the server caps it too — a deliberate double guard). Entries
 * arrive in server order (timestamp descending, deterministic id tie-break) and are
 * returned verbatim: no client-side sorting or filtering, so the displayed order
 * stays evidentiarily deterministic.
 *
 * `from`/`to` are `YYYY-MM-DD` UTC strings; invalid combinations reject before
 * dispatch with an `ApiError` carrying `errorCode` (`INVALID_DATE_RANGE`,
 * `DATE_FUTURE` or `VALIDATION_FAILED`) and a field-specific `detail`. A 403
 * propagates untouched — it is a permission result to render, never a login
 * redirect.
 *
 * @param filters Query-builder filter set; all fields optional.
 * @param cursor Opaque `next_cursor` from a prior page; `null`/`undefined` = first page.
 * @param limit Desired page size; defaults to 50, clamped to a maximum of 200.
 * @param opts Cancellation signal owned by the calling view.
 */
export function queryAuditLogs(
  filters: AuditLogFilters,
  cursor?: string | null,
  limit?: number,
  opts: AuditRequestOptions = {},
): Promise<ApiResult<Page<AuditLogEntry>>> {
  validateFilters(filters);
  const requested = Math.floor(limit ?? DEFAULT_LIMIT);
  const resolved = Number.isFinite(requested) && requested > 0 ? Math.min(requested, MAX_LIMIT) : DEFAULT_LIMIT;
  if (Number.isFinite(requested) && requested > MAX_LIMIT) {
    // Metadata only — never request bodies, tokens or filter values.
    console.warn(`[auditLogs] limit ${requested} clamped to ${MAX_LIMIT}`);
  }
  // Filter values reach the transport as query values so apiClient encodes them
  // through URLSearchParams; string-interpolating them into the path would create
  // an injection vector and could corrupt Unicode identifiers.
  return apiClient.request<Page<AuditLogEntry>>('/audit-logs', {
    method: 'GET',
    signal: opts.signal,
    query: {
      userId: filters.userId,
      from: filters.from,
      to: filters.to,
      action: filters.action,
      resourceType: filters.resourceType,
      resourceId: filters.resourceId,
      // Cursor is opaque, untrusted text: a query value, never composed into a URL.
      cursor: cursor ?? undefined,
      limit: resolved,
    },
  });
}

/**
 * Request a cryptographically sealed audit-trail bundle for the given filters.
 *
 * Sent as a POST body so long filter sets never hit URL-length limits and no
 * financial or resource predicates land in a URL. Cancellation is caller-owned via
 * `opts.signal`: an abort rejects with a name-`AbortError` (not a generic network
 * failure) so `ExportTrailDialog` renders "Export cancelled" rather than "Export
 * failed".
 *
 * No automatic retry — each attempt mints a new sealed bundle and writes its own
 * export audit entry, so a failure surfaces for the user to re-trigger explicitly.
 *
 * The response arrives as an opaque blob and is never inspected here; the
 * `filename` from `Content-Disposition` is server-adjacent text and must be
 * sanitized by the consumer before it reaches an `<a download>` attribute.
 * Consumers create the object URL with `URL.createObjectURL`, so the CSP needs
 * `blob:` allowed for the download source.
 *
 * @param filters Same filter set as the query; all fields optional.
 * @param opts Cancellation signal for the in-flight export.
 */
export async function exportAuditTrail(
  filters: AuditLogFilters,
  opts: AuditRequestOptions = {},
): Promise<DownloadResult> {
  validateFilters(filters);
  // Explicit accept: the client's default download accept has no archive type, and
  // its content-type allowlist admits `application/octet-stream`, so a zip-sealed
  // bundle arrives as an opaque blob instead of tripping the response guard.
  return apiClient.download('/audit-logs/export', exportBodyFrom(filters), {
    method: 'POST',
    signal: opts.signal,
    accept: 'application/pdf,application/octet-stream',
  });
}
