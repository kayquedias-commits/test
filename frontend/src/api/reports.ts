// Typed service module for the report lifecycle (§4.1 surface): generate, retrieve,
// list, approve, reject, annotate, export, and async-job status.
// Invariants: every call delegates to apiClient — zero fetch(), zero hand-built
// auth/CSRF headers (idempotency-key and friends are pipeline-owned), zero DOM or
// web-storage access, no internal retry or cache. Guard-rail failures throw
// ValidationError before the wire trip; caller AbortError propagates unwrapped.
// Untrusted response strings (entity names, annotation/feedback text) are for
// framework-escaped rendering only and never enter a URL here.

import { apiClient } from '@/api/client';
import type { DownloadResult } from '@/api/client';
import type { ApiResult, Page } from '@/types/api';
import type {
  Annotation,
  ApprovalState,
  GenerateRequest,
  GenerateResult,
  JobStatus,
  PeriodInfo,
  ReportPage,
  ReportResponse,
} from '@/types/report';

/** Canonical server error codes; consuming components match these, not ad-hoc literals. */
export type { ErrorCode } from '@/types/api';

/** Server cap on cursor pages; an oversize client request is clamped, never sent. */
const MAX_PAGE_SIZE = 200;

/** Recommended table page size — keeps mobile/tablet rows navigable within the server cap. */
export const DEFAULT_PAGE_SIZE = 50;

/** Export formats the backend accepts, mirrored from the §4.1 export contract. */
export type ExportFormat = 'pdf' | 'csv' | 'xlsx';

const ALLOWED_EXPORT_FORMATS: readonly ExportFormat[] = ['pdf', 'csv', 'xlsx'];

/** Codes for client-side guard-rail rejections; stable so dialogs can target inline copy. */
export type ValidationErrorCode =
  | 'FEEDBACK_REQUIRED'
  | 'INVALID_FORMAT'
  | 'INVALID_IDENTIFIER'
  | 'IDEMPOTENCY_KEY_REQUIRED';

/**
 * Client-side guard-rail failure raised with zero network I/O. Distinct from the
 * transport's ApiError so the Approve/Reject dialog renders it inline
 * (aria-describedby, same paint frame) instead of as a server failure.
 */
export class ValidationError extends Error {
  readonly code: ValidationErrorCode;

  constructor(code: ValidationErrorCode, message: string) {
    super(message);
    this.name = 'ValidationError';
    this.code = code;
  }
}

/** Cursor-paginated row slice — the paged arm of getReport. */
export type ReportPageResponse = ReportPage;

/** One report-history listing row. Only `entity.id` may ever enter a URL; `name` is display-only. */
export interface ReportSummary {
  report_id: string;
  version_no: number;
  lifecycle_state: ApprovalState;
  report_type: string;
  entity: { id: string; name: string };
  period: PeriodInfo;
  generated_at_utc: string;
}

/** Rejection outcome: the updated artifact now carrying the revision-required state. */
export interface RejectResult {
  status: 'revision_required';
  report: ReportResponse;
}

// CWE-22 defense-in-depth: reject traversal, separators and control bytes before
// interpolation so the browser never issues a malformed request; encodeURIComponent
// alone would only hide the traversal, not refuse it.
const OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

function idSegment(value: string, label: string): string {
  if (typeof value !== 'string' || !OPAQUE_ID_PATTERN.test(value)) {
    throw new ValidationError('INVALID_IDENTIFIER', `${label} is not a valid opaque identifier`);
  }
  return encodeURIComponent(value);
}

function reportPath(id: string): string {
  return `/reports/${idSegment(id, 'Report id')}`;
}

function jobPath(jobId: string): string {
  return `/reports/jobs/${idSegment(jobId, 'Job id')}`;
}

function clampLimit(limit: number | undefined): number | undefined {
  if (limit === undefined) return undefined;
  if (!Number.isFinite(limit) || limit < 1) return DEFAULT_PAGE_SIZE;
  const floored = Math.floor(limit);
  if (floored > MAX_PAGE_SIZE) {
    // Silent clamp is the user-correct behavior; the warn is the developer signal
    // that rows were trimmed. Numbers only — never financial or entity content.
    const env = (import.meta as unknown as { env?: Record<string, unknown> }).env ?? {};
    if (env.PROD !== true) {
      console.warn(`reports: limit ${floored} clamped to ${MAX_PAGE_SIZE}`);
    }
    return MAX_PAGE_SIZE;
  }
  return floored;
}

const REPORTS_PATH = '/reports';
const GENERATE_PATH = '/reports/generate';

/**
 * POST /reports/generate — submits a generation with the required Idempotency-Key
 * header, forwarded verbatim (key generation lives in utils/idempotency, never here).
 * Resolves the discriminated GenerateResult: `status: 'completed'` (HTTP 200, full
 * `report`) or `status: 'queued'` (HTTP 202, `job_id` + `status_url`) — this module
 * never guesses which occurred. A caller abort surfaces as an untransformed
 * AbortError so cancel stays distinguishable from failure.
 */
export function generateReport(
  req: GenerateRequest,
  idempotencyKey: string,
  signal?: AbortSignal,
): Promise<ApiResult<GenerateResult>> {
  if (typeof idempotencyKey !== 'string' || idempotencyKey.trim() === '') {
    throw new ValidationError('IDEMPOTENCY_KEY_REQUIRED', 'A non-empty idempotency key is required to generate a report.');
  }
  return apiClient.request<GenerateResult>(GENERATE_PATH, {
    method: 'POST',
    body: req,
    idempotencyKey,
    signal,
  });
}

/** True when generation completed synchronously; narrows to the arm carrying the full report. */
export function isSyncResult(
  result: GenerateResult,
): result is Extract<GenerateResult, { status: 'completed' }> {
  return result.status === 'completed';
}

/**
 * GET /reports/{id} — full artifact when `page` is omitted; a cursor slice
 * (`?section&cursor&limit`) when provided. `limit` is floored and clamped to
 * [1, 200] before sending; oversize requests are clamped silently, never rejected.
 */
export function getReport(
  id: string,
  page?: { sectionId?: string; cursor?: string | null; limit?: number },
): Promise<ApiResult<ReportResponse | ReportPageResponse>> {
  const path = reportPath(id);
  if (!page) {
    return apiClient.request<ReportResponse>(path);
  }
  return apiClient.request<ReportPageResponse>(path, {
    query: {
      section: page.sectionId,
      cursor: page.cursor ?? undefined,
      limit: clampLimit(page.limit),
    },
  });
}

/**
 * GET /reports — cursor-paginated history. `from`/`to` are caller-normalized
 * ISO-UTC (YYYY-MM-DD) strings; fiscal period math is backend authority. An
 * empty `items` with `has_more: false` is a valid last page, never an error.
 */
export function listReports(q: {
  entityId?: string;
  from?: string;
  to?: string;
  type?: string;
  cursor?: string | null;
  limit?: number;
}): Promise<ApiResult<Page<ReportSummary>>> {
  return apiClient.request<Page<ReportSummary>>(REPORTS_PATH, {
    query: {
      entity: q.entityId,
      from: q.from,
      to: q.to,
      type: q.type,
      cursor: q.cursor ?? undefined,
      limit: clampLimit(q.limit),
    },
  });
}

/**
 * POST /reports/{id}/approve — returns the post-transition artifact
 * (lifecycle_state 'approved' plus publication metadata) so callers can
 * upsertReport after server confirmation; optimistic rollback is the hook's job.
 */
export function approveReport(id: string): Promise<ApiResult<ReportResponse>> {
  return apiClient.request<ReportResponse>(`${reportPath(id)}/approve`, { method: 'POST' });
}

/**
 * POST /reports/{id}/reject — body `{ feedback }`. Blank feedback throws
 * ValidationError('FEEDBACK_REQUIRED') before any I/O so the dialog keeps the
 * approver's typed text and shows inline copy instead of a loading flash on a
 * guaranteed-failure request. Feedback travels only in the JSON body, never a URL.
 */
export function rejectReport(id: string, feedback: string): Promise<ApiResult<RejectResult>> {
  if (typeof feedback !== 'string' || feedback.trim() === '') {
    throw new ValidationError('FEEDBACK_REQUIRED', 'Rejection requires written feedback for the analyst.');
  }
  return apiClient.request<RejectResult>(`${reportPath(id)}/reject`, {
    method: 'POST',
    body: { feedback },
  });
}

/** POST /reports/{id}/annotations — body `{ text }`; resolves the persisted annotation. */
export function annotateReport(id: string, text: string): Promise<ApiResult<Annotation>> {
  return apiClient.request<Annotation>(`${reportPath(id)}/annotations`, {
    method: 'POST',
    body: { text },
  });
}

/**
 * POST /reports/{id}/export — body `{ format }`. Formats outside the strict
 * pdf|csv|xlsx allowlist throw ValidationError('INVALID_FORMAT') before the wire
 * trip. Content-type allowlisting and the Content-Disposition filename are owned
 * by apiClient.download. A PDF-service outage surfaces as an ApiError with
 * errorCode 'PDF_SERVICE_UNAVAILABLE' intact for ExportMenu degradation copy;
 * aborting `signal` rejects with AbortError before any Blob is constructed.
 */
export function exportReport(
  id: string,
  format: ExportFormat,
  signal?: AbortSignal,
): Promise<DownloadResult> {
  if (!ALLOWED_EXPORT_FORMATS.includes(format)) {
    throw new ValidationError('INVALID_FORMAT', `Unsupported export format: ${String(format)}`);
  }
  return apiClient.download(`${reportPath(id)}/export`, { format }, { method: 'POST', signal });
}

/**
 * GET /reports/jobs/{jobId} — one poll of async generation status
 * (state/progress/eta_seconds drive the progress bar and aria-live copy).
 * Polling cadence and backoff belong to useJobStatus, and the caller MUST abort
 * on unmount or route change — a leaked loop consumes the user's rate-limit
 * budget. Never fetch the server-provided `status_url` from a queued result
 * directly: always re-derive the request here from `job_id`.
 */
export function getJobStatus(jobId: string, signal?: AbortSignal): Promise<ApiResult<JobStatus>> {
  return apiClient.request<JobStatus>(jobPath(jobId), { signal });
}
