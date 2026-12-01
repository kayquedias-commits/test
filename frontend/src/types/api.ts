/**
 * Wire-format contracts shared by the API client and every hook.
 *
 * Pure type declarations — zero imports, zero runtime code (compiles to nothing).
 * Field names mirror backend Pydantic DTOs (snake_case) literally; any
 * conversion happens client-side, never here.
 */

/** Standard cursor-pagination envelope: `has_more` is required so an empty page is never ambiguous (last page vs. error). */
export interface Page<T> {
  items: T[];
  next_cursor: string | null;
  has_more: boolean;
}

/**
 * Closed error taxonomy mirrored from the backend. Adding a backend code
 * without adding a member here is a compile error by design — it forces an
 * `errorCopy` string instead of a generic fallback message.
 * `'UNAUTHORIZED'` maps to the 401 session-expiry flow (re-auth with
 * navigation-context preservation). `'UNKNOWN'` is the fallback and stays last.
 */
export type ErrorCode =
  | 'VALIDATION_FAILED'
  | 'INVALID_DATE_RANGE'
  | 'EMPTY_RESULT'
  | 'PRECISION_OVERFLOW'
  | 'INSUFFICIENT_PERMISSION'
  | 'SEGREGATION_OF_DUTIES'
  | 'REPORT_SEALED'
  | 'CONCURRENT_GENERATION_CONFLICT'
  | 'IDEMPOTENCY_CONFLICT'
  | 'SOURCE_UNAVAILABLE'
  | 'PARTIAL_DATA_INCOMPLETE'
  | 'PDF_SERVICE_UNAVAILABLE'
  | 'RATE_LIMITED'
  | 'TIMEOUT'
  | 'AUDIT_STORE_UNAVAILABLE'
  | 'NOT_FOUND'
  | 'UNAUTHORIZED'
  | 'UNKNOWN';

/** RFC 7807 problem document plus platform extensions. */
export interface ProblemDetails {
  /** RFC 7807 URI. Validate scheme is https: before using as href. */
  type: string;
  /** UNTRUSTED server text. Render only via errorCopy static strings or textContent; never innerHTML. */
  title: string;
  status: number;
  /** UNTRUSTED server text. Render only via errorCopy static strings or textContent; never innerHTML. */
  detail?: string;
  /** Opaque token (UUIDv4/ULID). Never construct sequential URLs from this value. */
  correlation_id?: string;
  error_code?: ErrorCode;
  retry_after?: number;
}

/**
 * Response metadata synthesized by the API client. `correlationId` is
 * camelCase because the client composes it from response headers; every other
 * field on every other type in this file is a raw wire name.
 */
export interface ResponseMeta {
  /** Opaque token (UUIDv4/ULID). Never construct sequential URLs from this value. */
  correlationId: string | null;
  /** `'unknown'` must render as an explicit visible indicator — never assumed fresh. */
  freshness: 'fresh' | 'stale' | 'unknown';
  staleAgeSeconds?: number;
  rateLimit?: { limit: number; remaining: number; resetAt: string } | null;
}

/** Successful API response: payload plus metadata for freshness/rate-limit awareness. */
export type ApiResult<T> = { data: T; meta: ResponseMeta };

/** A single in-app notification as returned by the notifications endpoint. */
export interface NotificationItem {
  /** Opaque token (UUIDv4/ULID). Never construct sequential URLs from this value. */
  id: string;
  event_type: string;
  /** UNTRUSTED server text. Render via textContent or framework escaping only. Never innerHTML. */
  message: string;
  created_at_utc: string;
  read: boolean;
  /** Opaque identifier (UUIDv4/ULID) — never a sequential integer in URL construction. */
  report_id?: string | null;
}

/** Per-dependency health probe result. */
export interface DependencyStatus {
  status: 'ok' | 'degraded' | 'down';
  latency_ms?: number;
  /** UNTRUSTED diagnostic text. Render only in Admin/IT-Support role-gated surfaces, textContent only. */
  detail?: string;
}

/** Aggregate health payload from the health endpoint. */
export interface HealthStatus {
  status: 'ok' | 'degraded' | 'down';
  dependencies: Record<string, DependencyStatus>;
  async_queue_depth?: number;
  /** Render as text only; never into attributes or script contexts. */
  version?: string;
}

/** One structured generation-log row (admin triage / audit views). `'cancelled'` distinguishes user/session-initiated cancellation from a system failure. */
export interface GenerationLogRow {
  timestamp_utc: string;
  /** UNTRUSTED server text. Render via textContent or framework escaping only. Never innerHTML. */
  event: string;
  outcome: 'succeeded' | 'failed' | 'queued' | 'cancelled';
  /** Opaque identifier (UUIDv4/ULID) — never a sequential integer in URL construction. */
  report_id?: string | null;
  /** Opaque token (UUIDv4/ULID). Never construct sequential URLs from this value. */
  job_id?: string | null;
  /** PII-bearing identifier. Render only on Admin/Compliance role-gated surfaces. */
  actor_id?: string | null;
  error_code?: ErrorCode | null;
  /** Opaque token (UUIDv4/ULID). Never construct sequential URLs from this value. */
  correlation_id: string;
  duration_ms?: number | null;
}

/** Cursor-pagination query parameters; the server caps `limit` at 200. */
export interface CursorQuery {
  /** Opaque cursor token from a prior response's `next_cursor`. */
  cursor?: string | null;
  limit?: number;
}
